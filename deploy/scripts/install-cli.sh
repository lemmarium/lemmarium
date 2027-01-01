#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then
  echo "ERROR: please pipe this installer to 'bash' (not 'sh'), e.g.:" >&2
  echo "  curl -sSfL https://raw.githubusercontent.com/lemmarium/lemmarium/main/deploy/scripts/install-cli.sh | bash" >&2
  exit 1
fi
set -euo pipefail

# Lemmarium Standalone CLI Installer for Linux x86_64 (Researchers / AI Provers)
#
# Usage:
#   curl -sSfL https://raw.githubusercontent.com/lemmarium/lemmarium/main/deploy/scripts/install-cli.sh | bash
#   curl -sSfL https://raw.githubusercontent.com/lemmarium/lemmarium/main/deploy/scripts/install-cli.sh | bash -s -- --with-foundation
#   curl -sSfL https://raw.githubusercontent.com/lemmarium/lemmarium/main/deploy/scripts/install-cli.sh | bash -s -- --version v1.0.0-rc.17
#
# Installs ONLY `lemmarium-cli` (no validator daemon, no systemd, no root/sudo required).
# For Linux x86_64 validator / Archive DA nodes, use `install-node.sh` instead.

readonly R2_BASE="https://r2.lemmarium.org"
readonly GH_REPO="lemmarium/lemmarium"

VERSION=""
BIN_DIR="${HOME}/.local/bin"
WITH_FOUNDATION=0

usage() {
  cat <<'EOF'
Usage: install-cli.sh [OPTIONS]

Options:
  --version <TAG>     Install a specific release tag (default: latest)
  --bin-dir <DIR>     Target binary directory (default: ~/.local/bin)
  --with-foundation   (Linux x86_64) Also install Stripped Mathlib v4.36.0 into
                      ~/.lemmarium/foundation for local `lemmarium-cli check --local`
  -h, --help          Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --bin-dir) BIN_DIR="$2"; shift 2 ;;
    --with-foundation) WITH_FOUNDATION=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: required command '$1' not found in PATH." >&2
    exit 1
  fi
}

need_cmd curl
need_cmd tar

OS="$(uname -s)"
ARCH="$(uname -m)"
case "${OS}:${ARCH}" in
  Linux:x86_64|Linux:amd64)
    TARGET="x86_64-linux"
    ;;
  *)
    echo "ERROR: prebuilt lemmarium-cli currently supports Linux x86_64 and Windows x86_64 (detected: ${OS} ${ARCH})." >&2
    echo "Build from source with: cargo install --git https://github.com/${GH_REPO} lemmarium-cli --locked" >&2
    exit 1
    ;;
esac

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "ERROR: neither sha256sum nor shasum found." >&2
    exit 1
  fi
}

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

if [[ -z "$VERSION" ]]; then
  VERSION="$(resolve_latest_version)"
fi

ASSET="lemmarium-cli-${VERSION}-${TARGET}.tar.gz"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

download_asset() {
  local name="$1"
  local out="$2"
  local gh_url="https://github.com/${GH_REPO}/releases/download/${VERSION}/${name}"
  local r2_url="${R2_BASE}/releases/${VERSION}/${name}"
  if curl -fL --retry 3 --retry-delay 2 -A "lemmarium-installer/1.0" -sS -o "$out" "$gh_url" 2>/dev/null; then
    return 0
  fi
  echo "[install-cli] Falling back to R2 mirror for ${name}..." >&2
  curl -fL --retry 3 --retry-delay 2 -A "lemmarium-installer/1.0" -sS -o "$out" "$r2_url"
}

echo "[install-cli] Installing lemmarium-cli ${VERSION} (${TARGET})..."
download_asset "$ASSET" "${TMP_DIR}/${ASSET}"
download_asset "SHA256SUMS.txt" "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED_SHA="$(awk -v f="$ASSET" '$2 == f || $2 == "*"f {print tolower($1); exit}' "${TMP_DIR}/SHA256SUMS.txt")"
if [[ -z "$EXPECTED_SHA" ]]; then
  echo "ERROR: SHA256SUMS.txt does not contain an entry for ${ASSET}." >&2
  exit 1
fi
ACTUAL_SHA="$(sha256_file "${TMP_DIR}/${ASSET}" | tr '[:upper:]' '[:lower:]')"
if [[ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]]; then
  echo "SECURITY VIOLATION: SHA-256 mismatch for ${ASSET} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})." >&2
  exit 1
fi
echo "[install-cli] Verified SHA-256 (${ACTUAL_SHA:0:16}...)."

mkdir -p "$BIN_DIR" "${TMP_DIR}/extract"
tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}/extract"

CLI_SRC="$(find "${TMP_DIR}/extract" -maxdepth 3 -type f -name 'lemmarium-cli' | head -n1)"
if [[ -z "$CLI_SRC" ]]; then
  echo "ERROR: archive ${ASSET} did not contain lemmarium-cli binary." >&2
  exit 1
fi
install -m 0755 "$CLI_SRC" "${BIN_DIR}/lemmarium-cli"
echo "[install-cli] Installed -> ${BIN_DIR}/lemmarium-cli"

HARNESS_SRC="$(find "${TMP_DIR}/extract" -maxdepth 3 -type d -name 'harness' | head -n1 || true)"
if [[ -n "$HARNESS_SRC" ]]; then
  mkdir -p "${HOME}/.lemmarium"
  rm -rf "${HOME}/.lemmarium/harness"
  cp -a "$HARNESS_SRC" "${HOME}/.lemmarium/harness"
  echo "[install-cli] Installed harness -> ${HOME}/.lemmarium/harness"
fi

if [[ "$WITH_FOUNDATION" -eq 1 ]]; then
  if [[ "$TARGET" != "x86_64-linux" ]]; then
    echo "WARN: --with-foundation is only supported on Linux x86_64 (skipping on ${TARGET})." >&2
  elif [[ ! -f "${HOME}/.lemmarium/harness/tools/install_foundation.py" ]]; then
    echo "ERROR: harness/tools/install_foundation.py missing from archive; cannot install foundation." >&2
    exit 1
  else
    need_cmd python3
    need_cmd zstd
    echo "[install-cli] Downloading & verifying Stripped Mathlib v4.36.0 from ${R2_BASE}/mathlib/v4.36.0/..."
    python3 "${HOME}/.lemmarium/harness/tools/install_foundation.py" --dest "${HOME}/.lemmarium/foundation"
  fi
fi

echo ""
"${BIN_DIR}/lemmarium-cli" --version
echo ""
case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    echo "NOTE: Add ${BIN_DIR} to your PATH:"
    echo "  export PATH=\"${BIN_DIR}:\$PATH\""
    echo ""
    ;;
esac
echo "Ready! Default network is Devnet (https://devnet-api.lemmarium.org)."
echo "  lemmarium-cli network           # inspect or switch (devnet / mainnet / local)"
echo "  lemmarium-cli wallet new        # create post-quantum ML-DSA-44 wallet (~/.lemmarium/wallet.json)"
echo "  lemmarium-cli faucet --wait     # claim Devnet test QED"
echo "  lemmarium-cli balance           # check wallet balance"
