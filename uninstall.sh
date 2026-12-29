#!/usr/bin/env bash
set -euo pipefail

HOME_DIR="${HOME:-$(cd ~ && pwd)}"
BIN_DIR="${HOME_DIR}/.local/bin"
FIK_DIR="${HOME_DIR}/.fik"

if [ -x "${BIN_DIR}/fik" ]; then
  "${BIN_DIR}/fik" uninstall
  exit 0
fi

if [ -f "${FIK_DIR}/state.json" ]; then
  if command -v node >/dev/null 2>&1; then
    node -e "
      const fs = require('node:fs');
      try {
        const s = JSON.parse(fs.readFileSync(process.argv[1], 'utf8'));
        for (const pid of [s.tunnelPid, s.serverPid]) {
          if (typeof pid === 'number' && pid > 0) {
            try { process.kill(pid, 'SIGTERM'); } catch {}
          }
        }
      } catch {}
    " "${FIK_DIR}/state.json" || true
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c "
import json, os, signal, sys
try:
    s = json.load(open(sys.argv[1]))
    for k in ('tunnelPid', 'serverPid'):
        pid = s.get(k)
        if isinstance(pid, int) and pid > 0:
            try: os.kill(pid, signal.SIGTERM)
            except OSError: pass
except Exception:
    pass
" "${FIK_DIR}/state.json" || true
  fi
fi

if [ -d "${FIK_DIR}" ]; then
  rm -rf "${FIK_DIR}"
  echo "[fik] Removed ${FIK_DIR}"
fi

if [ -f "${BIN_DIR}/start" ] && grep -q '# fik-start-shim' "${BIN_DIR}/start"; then
  rm -f "${BIN_DIR}/start"
  echo "[fik] Removed ${BIN_DIR}/start"
fi

if [ -f "${BIN_DIR}/uninstall" ] && grep -q '# fik-uninstall-shim' "${BIN_DIR}/uninstall"; then
  rm -f "${BIN_DIR}/uninstall"
  echo "[fik] Removed ${BIN_DIR}/uninstall"
fi

if [ -f "${BIN_DIR}/fik" ]; then
  rm -f "${BIN_DIR}/fik"
  echo "[fik] Removed ${BIN_DIR}/fik"
fi

for name in fik start uninstall; do
  link="/usr/local/bin/${name}"
  if [ -L "${link}" ] && [ "$(readlink "${link}" 2>/dev/null || true)" = "${BIN_DIR}/${name}" ]; then
    rm -f "${link}"
    echo "[fik] Removed ${link}"
  fi
done

echo "[fik] Uninstalled cleanly."
