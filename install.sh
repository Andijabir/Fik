#!/usr/bin/env bash
set -euo pipefail

HOME_DIR="${HOME:-$(cd ~ && pwd)}"
BIN_DIR="${HOME_DIR}/.local/bin"
BASE_URL="${FIK_BASE_URL:-https://raw.githubusercontent.com/Andijabir/Fik/main}"
RELEASE_BASE="${FIK_RELEASE_BASE:-https://github.com/Andijabir/Fik/releases/latest/download}"
FIK_RUNTIME="${FIK_RUNTIME:-auto}"

START_URL="${BASE_URL}/start"
UNINSTALL_URL="${BASE_URL}/uninstall"

echo "[fik] Installer started (runtime: ${FIK_RUNTIME})..."

download_file() {
  local url="$1"
  local dest="$2"
  local err=""
  if command -v curl >/dev/null 2>&1; then
    if curl -4 -fsSL --show-error --connect-timeout 10 --max-time 45 "$url" -o "$dest" </dev/null; then
      return 0
    fi
    if curl -fsSL --show-error --connect-timeout 10 --max-time 45 "$url" -o "$dest" </dev/null; then
      return 0
    fi
    err="curl failed for $url"
  fi
  if command -v wget >/dev/null 2>&1; then
    if wget -q --timeout=15 --tries=2 -O "$dest" "$url" </dev/null; then
      return 0
    fi
    err="${err:+$err; }wget failed for $url"
  fi
  if [ -z "$err" ]; then
    echo "[fik] Either curl or wget is required to install fik." >&2
  else
    echo "[fik] Download failed: ${err}" >&2
  fi
  exit 1
}

try_download_file() {
  local url="$1"
  local dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -4 -fsSL --connect-timeout 5 --max-time 15 "$url" -o "$dest" </dev/null 2>/dev/null && return 0
    curl -fsSL --connect-timeout 5 --max-time 15 "$url" -o "$dest" </dev/null 2>/dev/null && return 0
    return 1
  elif command -v wget >/dev/null 2>&1; then
    wget -q --timeout=10 --tries=1 -O "$dest" "$url" </dev/null 2>/dev/null
  else
    return 1
  fi
}

is_valid_binary() {
  local file="$1"
  if [ ! -f "$file" ]; then
    return 1
  fi
  local size
  size="$(wc -c < "$file" | tr -d ' ')"
  if [ "${size:-0}" -lt 500000 ]; then
    return 1
  fi
  if command -v od >/dev/null 2>&1; then
    local magic
    magic="$(od -An -tx1 -N4 "$file" 2>/dev/null | tr -d ' \n')"
    case "$magic" in
      7f454c46|cffaedfe|feedfacf|cafebabe|bebafeca) return 0 ;;
      *) return 1 ;;
    esac
  fi
  return 0
}

try_install_go() {
  local os_name arch_name go_os go_arch url
  os_name="$(uname -s 2>/dev/null || echo unknown)"
  arch_name="$(uname -m 2>/dev/null || echo unknown)"
  case "$os_name" in
    Linux) go_os="linux" ;;
    Darwin) go_os="darwin" ;;
    *) return 1 ;;
  esac
  case "$arch_name" in
    x86_64|amd64) go_arch="amd64" ;;
    aarch64|arm64) go_arch="arm64" ;;
    *) return 1 ;;
  esac
  url="${RELEASE_BASE}/fik-${go_os}-${go_arch}"
  echo "[fik] Checking prebuilt Go binary (${go_os}/${go_arch})..."
  rm -f "${TMP_DIR}/fik"
  if try_download_file "$url" "${TMP_DIR}/fik" && is_valid_binary "${TMP_DIR}/fik"; then
    SELECTED_RUNTIME="go (${go_os}/${go_arch} binary)"
    return 0
  fi
  rm -f "${TMP_DIR}/fik"
  return 1
}

has_node18() {
  command -v node >/dev/null 2>&1 || return 1
  local major
  major="$(node -p "process.versions.node.split('.')[0]" </dev/null 2>/dev/null || echo "0")"
  [ "${major:-0}" -ge 18 ]
}

has_python38() {
  command -v python3 >/dev/null 2>&1 || return 1
  python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)' </dev/null >/dev/null 2>&1
}

has_ruby27() {
  command -v ruby >/dev/null 2>&1 || return 1
  ruby -e 'exit(Gem::Version.new(RUBY_VERSION) >= Gem::Version.new("2.7") ? 0 : 1)' </dev/null >/dev/null 2>&1
}

install_script() {
  local runtime="$1"
  local file_url=""
  local shebang=""
  case "$runtime" in
    node)
      file_url="${BASE_URL}/fik.mjs"
      shebang='^#!/usr/bin/env node'
      ;;
    python)
      file_url="${BASE_URL}/fik.py"
      shebang='^#!/usr/bin/env python3'
      ;;
    ruby)
      file_url="${BASE_URL}/fik.rb"
      shebang='^#!/usr/bin/env ruby'
      ;;
    *)
      echo "[fik] Unknown runtime: ${runtime}" >&2
      exit 1
      ;;
  esac

  echo "[fik] Downloading ${runtime} CLI from ${file_url}..."
  download_file "${file_url}" "${TMP_DIR}/fik"
  if ! head -n 1 "${TMP_DIR}/fik" | grep -q "${shebang}"; then
    echo "[fik] Downloaded file is not a valid ${runtime} fik CLI script (got HTML or unexpected response)." >&2
    echo "[fik] Check that ${file_url} is reachable and returns raw source code." >&2
    exit 1
  fi
  SELECTED_RUNTIME="${runtime}"
}

mkdir -p "${BIN_DIR}"
TMP_DIR="$(mktemp -d "${BIN_DIR}/.fik-install.XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT

SELECTED_RUNTIME=""

case "${FIK_RUNTIME}" in
  auto)
    if try_install_go; then
      :
    elif has_node18; then
      install_script node
    elif has_python38; then
      install_script python
    elif has_ruby27; then
      install_script ruby
    else
      echo "[fik] No supported runtime found." >&2
      echo "[fik] Need one of: published Go release binary, Node.js 18+, Python 3.8+, or Ruby 2.7+." >&2
      exit 1
    fi
    ;;
  go)
    if ! try_install_go; then
      echo "[fik] Could not download a valid Go release binary from ${RELEASE_BASE}." >&2
      echo "[fik] Publish a release tag (v*) or run with FIK_RUNTIME=node|python|ruby|auto." >&2
      exit 1
    fi
    ;;
  node)
    if ! has_node18; then
      echo "[fik] Node.js 18+ is required for FIK_RUNTIME=node." >&2
      exit 1
    fi
    install_script node
    ;;
  python|python3)
    if ! has_python38; then
      echo "[fik] Python 3.8+ is required for FIK_RUNTIME=python." >&2
      exit 1
    fi
    install_script python
    ;;
  ruby)
    if ! has_ruby27; then
      echo "[fik] Ruby 2.7+ is required for FIK_RUNTIME=ruby." >&2
      exit 1
    fi
    install_script ruby
    ;;
  *)
    echo "[fik] Invalid FIK_RUNTIME='${FIK_RUNTIME}'. Use: auto, go, node, python, or ruby." >&2
    exit 1
    ;;
esac

download_file "${START_URL}" "${TMP_DIR}/start"
download_file "${UNINSTALL_URL}" "${TMP_DIR}/uninstall"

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

GLOBAL_LINKED=0
if [ "$(id -u)" -eq 0 ] && [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
  linked_count=0
  for name in fik start uninstall; do
    target="${BIN_DIR}/${name}"
    link="/usr/local/bin/${name}"
    if [ ! -e "${link}" ] && [ ! -L "${link}" ]; then
      ln -s "${target}" "${link}"
      linked_count=$((linked_count + 1))
    elif [ -L "${link}" ] && [ "$(readlink "${link}" 2>/dev/null || true)" = "${target}" ]; then
      ln -sf "${target}" "${link}"
      linked_count=$((linked_count + 1))
    fi
  done
  if [ "${linked_count}" -eq 3 ]; then
    case ":${PATH}:" in
      *":/usr/local/bin:"*) GLOBAL_LINKED=1 ;;
    esac
  fi
fi

case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    if [ "${GLOBAL_LINKED}" -eq 1 ]; then
      echo ""
      echo "Linked fik, start, and uninstall into /usr/local/bin (ready in fresh shells and notebooks)."
    else
      for rc in "${HOME_DIR}/.bashrc" "${HOME_DIR}/.bash_profile" "${HOME_DIR}/.zshrc" "${HOME_DIR}/.profile"; do
        if [ -f "${rc}" ] && ! grep -q '.local/bin' "${rc}"; then
          printf '\nexport PATH="$HOME/.local/bin:$PATH"\n' >> "${rc}"
        fi
      done
      echo ""
      echo "Added ~/.local/bin to your shell profile. Run this once in your current shell:"
      echo "  export PATH=\"\$HOME/.local/bin:\$PATH\""
      echo "Or run directly (works in notebook/fresh subshells):"
      echo "  ${BIN_DIR}/start fik --background"
    fi
    ;;
esac

echo ""
echo "Installed fik (${SELECTED_RUNTIME}) to ${BIN_DIR}/fik"
echo "Repo: https://github.com/Andijabir/Fik"
echo ""
echo "Start (detached):              start fik"
echo "Start (survives disconnect):   start fik --background"
echo "See all flags & descriptions:  fik help"
echo "Stop active session:           fik stop"
echo "Uninstall anytime:             uninstall fik"
