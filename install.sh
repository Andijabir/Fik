#!/usr/bin/env bash
set -euo pipefail

HOME_DIR="${HOME:-$(cd ~ && pwd)}"
BIN_DIR="${HOME_DIR}/.local/bin"
BASE_URL="${FIK_BASE_URL:-https://raw.githubusercontent.com/Andijabir/Fik/main}"

FIK_URL="${BASE_URL}/fik.mjs"
START_URL="${BASE_URL}/start"
UNINSTALL_URL="${BASE_URL}/uninstall"

download_file() {
  local url="$1"
  local dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    echo "[fik] Either curl or wget is required to install fik." >&2
    exit 1
  fi
}

if ! command -v node >/dev/null 2>&1; then
  echo "[fik] Node.js 18+ is required. Install Node.js via cPanel Setup Node.js App or nvm first." >&2
  exit 1
fi

NODE_MAJOR=$(node -p "process.versions.node.split('.')[0]" 2>/dev/null || echo "0")
if [ "${NODE_MAJOR}" -lt 18 ]; then
  echo "[fik] Found Node.js v${NODE_MAJOR}. Please upgrade to Node.js 18 or newer." >&2
  exit 1
fi

mkdir -p "${BIN_DIR}"
TMP_DIR="$(mktemp -d "${BIN_DIR}/.fik-install.XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "[fik] Downloading from ${BASE_URL}..."
download_file "${FIK_URL}" "${TMP_DIR}/fik"
download_file "${START_URL}" "${TMP_DIR}/start"
download_file "${UNINSTALL_URL}" "${TMP_DIR}/uninstall"

# Guard against HTML error pages or auth redirects
if ! head -n 1 "${TMP_DIR}/fik" | grep -q '^#!/usr/bin/env node'; then
  echo "[fik] Downloaded file is not a valid fik CLI script (got HTML or unexpected response)." >&2
  echo "[fik] Check that ${FIK_URL} is reachable and returns raw JavaScript." >&2
  exit 1
fi
if ! grep -q '# fik-start-shim' "${TMP_DIR}/start"; then
  echo "[fik] Downloaded start shim is invalid from ${START_URL}." >&2
  exit 1
fi
if ! grep -q '# fik-uninstall-shim' "${TMP_DIR}/uninstall"; then
  echo "[fik] Downloaded uninstall shim is invalid from ${UNINSTALL_URL}." >&2
  exit 1
fi

chmod 755 "${TMP_DIR}/fik" "${TMP_DIR}/start" "${TMP_DIR}/uninstall"
mv -f "${TMP_DIR}/fik" "${BIN_DIR}/fik"
mv -f "${TMP_DIR}/start" "${BIN_DIR}/start"
mv -f "${TMP_DIR}/uninstall" "${BIN_DIR}/uninstall"

case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    for rc in "${HOME_DIR}/.bashrc" "${HOME_DIR}/.bash_profile" "${HOME_DIR}/.zshrc" "${HOME_DIR}/.profile"; do
      if [ -f "${rc}" ] && ! grep -q '.local/bin' "${rc}"; then
        printf '\nexport PATH="$HOME/.local/bin:$PATH"\n' >> "${rc}"
      fi
    done
    echo ""
    echo "Added ~/.local/bin to your shell profile. Run this once in your current shell:"
    echo "  export PATH=\"\$HOME/.local/bin:\$PATH\""
    ;;
esac

echo ""
echo "Installed fik to ${BIN_DIR}/fik"
echo "Repo: https://github.com/Andijabir/Fik"
echo ""
echo "Start (or renew tunnel):  start fik"
echo "Stop active session:      fik stop"
echo "Uninstall anytime:        uninstall fik"
