# fik

Zero-dependency CLI that exposes any web host terminal (cPanel, Plesk, DirectAdmin, or standard Linux/macOS shell) as an authenticated MCP server and REST API over a temporary Cloudflare Quick Tunnel.

Repository: https://github.com/Andijabir/Fik

## Supported Runtimes

`install.sh` picks the first available option automatically (override with `FIK_RUNTIME`):

| Runtime | File | Requirement | `FIK_RUNTIME` |
| --- | --- | --- | --- |
| Go (static binary) | `cmd/fik/main.go` | Published GitHub Release (`linux`/`darwin`, `amd64`/`arm64`) | `FIK_RUNTIME=go` |
| Node.js | `fik.mjs` | Node.js 18+ (stdlib only) | `FIK_RUNTIME=node` |
| Python | `fik.py` | Python 3.8+ (stdlib only) | `FIK_RUNTIME=python` |
| Ruby | `fik.rb` | Ruby 2.7+ (stdlib only) | `FIK_RUNTIME=ruby` |

- `curl` or `wget`
- No `sudo` or package manager install required (`cloudflared` is downloaded automatically to `~/.fik/bin` if missing)

## Install

```bash
curl -4 -fSL --show-error --connect-timeout 10 --max-time 60 https://raw.githubusercontent.com/Andijabir/Fik/main/install.sh | bash
```

Force a specific runtime:

```bash
curl -4 -fSL --show-error --connect-timeout 10 --max-time 60 https://raw.githubusercontent.com/Andijabir/Fik/main/install.sh | FIK_RUNTIME=python bash
```

To publish static Go binaries automatically via GitHub Actions (`.github/workflows/release.yml`), push a version tag:

```bash
git tag v1.5.1 && git push --tags
```

Manual install (swap `fik.mjs` for `fik.py` or `fik.rb` as needed):

```bash
mkdir -p ~/.local/bin
curl -4 -fSL --show-error --connect-timeout 10 --max-time 60 https://raw.githubusercontent.com/Andijabir/Fik/main/fik.mjs -o ~/.local/bin/fik && chmod +x ~/.local/bin/fik
curl -4 -fSL --show-error --connect-timeout 10 --max-time 60 https://raw.githubusercontent.com/Andijabir/Fik/main/start -o ~/.local/bin/start && chmod +x ~/.local/bin/start
curl -4 -fSL --show-error --connect-timeout 10 --max-time 60 https://raw.githubusercontent.com/Andijabir/Fik/main/uninstall -o ~/.local/bin/uninstall && chmod +x ~/.local/bin/uninstall
export PATH="$HOME/.local/bin:$PATH"
```

### Jupyter / Google Colab

Code cells run Python (not bash), and each `!` call starts a fresh shell without loading your shell profile:

```python
!curl -4 -fsSL --show-error --connect-timeout 10 --max-time 60 https://raw.githubusercontent.com/Andijabir/Fik/main/install.sh | bash
!start fik --background
```

When running as `root` (as in Colab), `install.sh` links `fik`, `start`, and `uninstall` into `/usr/local/bin` automatically. On non-root notebooks, either call `!~/.local/bin/start fik --background` directly or run this once in Python:

```python
import os
os.environ["PATH"] = os.path.expanduser("~/.local/bin") + ":" + os.environ["PATH"]
```

> Note: `install.sh` and `fik update` download directly from `main` on `Andijabir/Fik`. Push any local repo updates to `main` first so the one-liner and `fik update` serve the latest version.

## Usage

Start the API, MCP server, and temporary Cloudflare Tunnel:

```bash
start fik
```

Copy the printed block (Web UI link, temporary 6-digit startup code, MCP URL, REST API URL, Bearer API key, session expiry time, and JSON config). If your browser shows `DNS_PROBE_FINISHED_NXDOMAIN`, the fastest fix is enabling Secure DNS (`1.1.1.1` Cloudflare) in your browser settings to bypass slow ISP DNS caching—otherwise wait ~60 seconds before opening the link (opening it too early can negatively cache `NXDOMAIN` for minutes; on Windows, run `ipconfig /flushdns` to clear it). Open the Web UI URL (`/` or `/ui`) on the same tunnel link, sign in with the startup code (expires after 5 minutes), and set your own password (minimum 6 characters). Controls and logs stay locked until the startup code is replaced.

From the Web UI you can:
- Change the Web UI password (minimum 6 characters; stored as a salted SHA-256 hash in memory, never written in plaintext to `~/.fik/state.json`)
- Toggle agent permissions live (`readOnly`, `noShell`, `noSudo`, `noRoot`)
- Manage keepalive mode (`off`, `ping`, `tmux`, `screen`, or `nohup`) — bounded by the session's maximum lifetime
- Inspect incoming requests and commands with exact UTC timestamps, status, duration, IP, and blocked reasons; filter by `All`, `Blocked`, or `OK`, expand any row for full details, export CSV (formula-escaped) or JSON, clear the activity log and `~/.fik/audit.log`, or stop the active session directly from the top bar (two-step inline confirmation)

Paste the MCP URL, API key, or JSON config into your AI agent (Claude Code / Claude Desktop, Cursor, OpenBot, Windsurf, or any Streamable HTTP MCP client).

If the temporary Cloudflare Tunnel or session lifetime expires, run `start fik` again. It stops the previous session, rotates the API key and temporary startup code, and creates a new tunnel URL. Before printing the banner, `fik` self-checks the public `/health` endpoint and warns clearly if outbound HTTPS from the host is blocked or slow.

### Commands

| Command | Description |
| --- | --- |
| `start fik [options]` | Start (or restart with a fresh API key and tunnel URL) |
| `fik start [options]` | Same as `start fik` |
| `fik restart [options]` | Rotate the API key and open a new tunnel |
| `fik status [--show-key]` | Check active server, tunnel status, background mode, and URL |
| `fik logs [target] [-n N]` | Tail `audit` (default, `~/.fik/audit.log`), `server`, `tunnel`, `bg`, or `fik` log |
| `fik doctor` | Diagnose `PATH`, IPv4 vs default `curl`, `cloudflared`, background tools, `uapi`, and active tunnel health |
| `fik update` | Download and install the latest `fik` release (preserving current runtime) |
| `fik stop` | Stop the running server, tunnel, and any background session |
| `uninstall fik` | Stop any active session and remove all `fik` files and shims |
| `fik uninstall` | Same as `uninstall fik` |
| `fik version` | Print the installed version |

### Options

| Flag | Description |
| --- | --- |
| `--background`, `--bg` | Recommended when away from screen. Detaches via `tmux`, `screen`, or `nohup` so `fik` keeps running even if your terminal closes or times out (logs in `~/.fik/bg.log`; mutually exclusive with `--keepalive`) |
| `--keepalive` | Keeps your current terminal open with a silent no-log ping every 60s to prevent idle logout (`Ctrl+C` returns to shell while `fik` stays running; mutually exclusive with `--background`) |
| `--no-shell` | Allows file edits, search, logs, and `cpanel_uapi`, while blocking arbitrary shell commands (`shell_exec`) |
| `--no-sudo` | Blocks `sudo`, `su`, `doas`, `pkexec`, and `visudo` in `shell_exec` (default: on) |
| `--allow-sudo` | Explicitly allow sudo-class commands in `shell_exec` |
| `--no-root` | Drops OS privileges to `nobody` when running as root and blocks system paths/root-level commands (default: on) |
| `--allow-root` | Explicitly allow running tools as root when `fik` itself runs as root |
| `--read-only` | Inspect-only mode (`host_info`, `log_tail`, `proc_list`, `cron_list`, `fs_list`, `fs_search`, `fs_read`). Blocks edits, deletes, cPanel changes, and shell commands (default: on when running as root) |
| `--allow-write` | Explicitly allow writes, deletes, cPanel changes, and shell when running as root |
| `--max-lifetime <min>` | Hard session lifetime cap in minutes, `1–1440` (default: `240` = 4h). Keepalive never extends this deadline |
| `--port <number>` | Bind the local server to a fixed port on `127.0.0.1` (defaults to an auto-assigned free port) |
| `--home <dir>` | Confine file tools to `<dir>` (defaults to `$HOME`) |
| `--no-tunnel` | Run locally on `127.0.0.1` without opening a public Cloudflare Tunnel |

## Uninstall

```bash
uninstall fik
```

Or one-line uninstall:

```bash
curl -4 -fSL --show-error --connect-timeout 10 --max-time 60 https://raw.githubusercontent.com/Andijabir/Fik/main/uninstall.sh | bash
```

Both stop any running session/tunnel, remove `~/.fik`, remove `~/.local/bin/fik`, and remove `~/.local/bin/start` and `~/.local/bin/uninstall` only if they match the `fik` shim markers.

## MCP Tools & REST Endpoints

All endpoints require `Authorization: Bearer <api_key>` (except `/health`). MCP uses Streamable HTTP JSON-RPC 2.0 at `/mcp` (`2026-07-28` with `server/discover`, plus backward-compatible `initialize` for `2025-11-25`, `2025-06-18`, and `2025-03-26`).

| Tool | Method & Endpoint | Category |
| --- | --- | --- |
| `host_info` | `GET /api/v1/host/info` | Host |
| `log_tail` | `GET /api/v1/logs/tail` | Host |
| `proc_list` | `GET /api/v1/proc/list` | Host |
| `cron_list` | `GET /api/v1/cron/list` | Host |
| `fs_list` | `GET /api/v1/fs/list` | Files |
| `fs_search` | `GET /api/v1/fs/search` | Files |
| `fs_read` | `GET /api/v1/fs/read` | Files |
| `fs_write` | `POST /api/v1/fs/write` | Files |
| `fs_patch` | `POST /api/v1/fs/patch` | Files |
| `fs_delete` | `DELETE /api/v1/fs/delete` | Files |
| `cpanel_uapi` | `POST /api/v1/cpanel/uapi` | cPanel |
| `shell_exec` | `POST /api/v1/shell/exec` | Shell |

## Security

- Local server binds strictly to `127.0.0.1` (never `0.0.0.0`).
- Every `start fik` generates a fresh cryptographically random Bearer token (`fik_...`).
- Token comparison uses constant-time comparison on SHA-256 digests (`crypto.timingSafeEqual`, `hmac.compare_digest`, `OpenSSL.fixed_length_secure_compare`, `subtle.ConstantTimeCompare`).
- Session state is written to `~/.fik/state.json` with owner-only permissions (`0o600`).
- File tools normalize paths and check realpaths to block directory traversal and symlink escapes outside `--home`. `fs_write` automatically creates missing parent directories inside the confined host root.
- `cpanel_uapi` runs without a shell with strict module, function, and key validation (and reports clearly if `uapi` is not installed on the host).
- Safe defaults: `noSudo` and `noRoot` are enabled by default; when started as root, `readOnly` is also enabled by default (explicit `--read-only`, `--no-sudo`, and `--no-root` always win over `--allow-*`).
- Real OS privilege dropping: when running as root with `noRoot` enabled, every command (`shell_exec`, `cpanel_uapi`, `cron_list`, `proc_list`) and every file tool (`fs_*`, `log_tail`) runs in an isolated child/worker dropped to `nobody` with `FIK_API_KEY` and `FIK_UI_PASSWORD` stripped from its environment. In this mode:
  - With `--allow-write` and no explicit `--home`, if the default directory is not writable by `nobody`, `fik` automatically uses `/tmp/fik-workspace` (`0700`, owned by `nobody`). If you pass an explicit `--home` that is not writable by `nobody`, startup prints a warning and `host_info` reports `hostRootWritable: false` and `effectiveUser: "nobody"`.
  - Internal `log_tail` shortcuts (`fik`, `server`, `tunnel`) are blocked because `~/.fik` is owned by root (run `fik logs <name>` on the host terminal, pass a log file inside the host root, or use `--allow-root` if explicitly trusted).
  - `proc_list` returns only processes owned by `nobody` and includes a `note` field explaining the filter.
  - The host `fik` binary (symlinked into `/root/.local/bin/fik`) is intentionally not executable by `nobody` to preserve `/root` (`0700`) isolation.
- Confinement and `no-root` shell policy: `fs_*` tools are strictly confined to the configured host root, while `shell_exec` starts with `cwd` inside the host root and OS permissions govern world-readable/writable paths (such as `/tmp`). When `noRoot` is enabled, read-only access to `/etc/os-release`, `/proc/meminfo`, `/proc/cpuinfo`, `/proc/version`, `/proc/uptime`, `/proc/loadavg`, and `systemctl --version` is explicitly allowed; writes to those paths and other system paths/commands remain blocked with the matched rule named in the error.
- API-key isolation: the agent's Bearer API key / `X-Api-Key` cannot access `/ui/api/*` (including `/ui/api/logs/clear` and `/ui/api/stop`; returns `403`), toggle permissions, change the Web UI password, or sign in as the Web UI password. Clear logs and stop session require an authenticated operator session cookie, `X-FIK-CSRF`, and completion of the forced password change.
- Web UI login hardening: 6-digit startup code expires after 5 minutes, first login requires changing to a password of at least 6 characters before controls or logs unlock, and failed login/current-password attempts trigger a global IP-independent escalating lockout (`5 → 60s`, `10 → 300s`, `15+ → 900s`).
- Hard session lifetime: sessions expire after `--max-lifetime` (default 240 minutes). Keepalive never extends `expiresAt`, and expired sessions stop keepalive workers, kill the tunnel, log `max-session-lifetime-expired`, and return `410`.
- Use `--read-only` or `--no-shell` whenever full shell access is not needed.

## Repository Files

- `fik.mjs` — zero-dependency Node.js 18+ CLI server and tunnel manager
- `fik.py` — zero-dependency Python 3.8+ stdlib CLI server and tunnel manager
- `fik.rb` — zero-dependency Ruby 2.7+ stdlib CLI server and tunnel manager
- `cmd/fik/main.go`, `go.mod` — zero-dependency Go 1.21+ static binary source
- `.github/workflows/release.yml` — builds and publishes Go binaries on `v*` tags
- `install.sh` — POSIX one-line multi-runtime installer
- `uninstall.sh` — POSIX one-line uninstaller
- `start` — lightweight shim enabling `start fik`
- `uninstall` — lightweight shim enabling `uninstall fik`
- `app/`, `components/`, `lib/` — Next.js web console and CLI generator
