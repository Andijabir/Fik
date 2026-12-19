# fik

Zero-dependency CLI that exposes any web host terminal (cPanel, Plesk, DirectAdmin, or standard Linux/macOS shell) as an authenticated MCP server and REST API over a temporary Cloudflare Quick Tunnel.

Repository: https://github.com/Andijabir/Fik

## Requirements

- Node.js 18 or newer
- `curl` or `wget`
- No `sudo` or npm install required (`cloudflared` is downloaded automatically to `~/.fik/bin` if missing)

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/Andijabir/Fik/main/install.sh | bash
```

Manual install:

```bash
mkdir -p ~/.local/bin
curl -fsSL https://raw.githubusercontent.com/Andijabir/Fik/main/fik.mjs -o ~/.local/bin/fik && chmod +x ~/.local/bin/fik
curl -fsSL https://raw.githubusercontent.com/Andijabir/Fik/main/start -o ~/.local/bin/start && chmod +x ~/.local/bin/start
curl -fsSL https://raw.githubusercontent.com/Andijabir/Fik/main/uninstall -o ~/.local/bin/uninstall && chmod +x ~/.local/bin/uninstall
export PATH="$HOME/.local/bin:$PATH"
```

## Usage

Start the API, MCP server, and temporary Cloudflare Tunnel:

```bash
start fik
```

Copy the printed block (MCP URL, REST API URL, Bearer API key, and JSON config) and paste it into your AI agent (Claude Desktop, Cursor, Windsurf, or any Streamable HTTP MCP client).

If the temporary Cloudflare Tunnel expires, run `start fik` again. It stops the previous session, rotates the API key, and creates a new tunnel URL.

### Commands

| Command | Description |
| --- | --- |
| `start fik [options]` | Start (or restart with a fresh API key and tunnel URL) |
| `fik start [options]` | Same as `start fik` |
| `fik restart [options]` | Rotate the API key and open a new tunnel |
| `fik status [--show-key]` | Check active server, tunnel status, and URL |
| `fik stop` | Stop the running server and tunnel |
| `uninstall fik` | Stop any active session and remove all `fik` files and shims |
| `fik uninstall` | Same as `uninstall fik` |
| `fik version` | Print the installed version |

### Options

| Flag | Description |
| --- | --- |
| `--read-only` | Only allow `host_info`, `fs_list`, and `fs_read` |
| `--no-shell` | Allow file tools and `cpanel_uapi`, disable `shell_exec` |
| `--port <number>` | Bind the local server to a specific port on `127.0.0.1` |
| `--home <dir>` | Confine file tools to `<dir>` (defaults to `$HOME`) |
| `--no-tunnel` | Run locally on `127.0.0.1` without opening a Cloudflare Tunnel |

## Uninstall

```bash
uninstall fik
```

Or one-line uninstall:

```bash
curl -fsSL https://raw.githubusercontent.com/Andijabir/Fik/main/uninstall.sh | bash
```

Both stop any running session/tunnel, remove `~/.fik`, remove `~/.local/bin/fik`, and remove `~/.local/bin/start` and `~/.local/bin/uninstall` only if they match the `fik` shim markers.

## MCP Tools & REST Endpoints

All endpoints require `Authorization: Bearer <api_key>` (except `/health`). MCP uses Streamable HTTP JSON-RPC 2.0 at `/mcp`.

| Tool | Method & Endpoint | Category |
| --- | --- | --- |
| `host_info` | `GET /api/v1/host/info` | Host |
| `fs_list` | `GET /api/v1/fs/list` | Files |
| `fs_read` | `GET /api/v1/fs/read` | Files |
| `fs_write` | `POST /api/v1/fs/write` | Files |
| `fs_delete` | `DELETE /api/v1/fs/delete` | Files |
| `cpanel_uapi` | `POST /api/v1/cpanel/uapi` | cPanel |
| `shell_exec` | `POST /api/v1/shell/exec` | Shell |

## Security

- Local server binds strictly to `127.0.0.1` (never `0.0.0.0`).
- Every `start fik` generates a fresh cryptographically random Bearer token (`fik_...`).
- Token comparison uses constant-time comparison (`crypto.timingSafeEqual`) on SHA-256 digests.
- Session state is written to `~/.fik/state.json` with owner-only permissions (`0o600`).
- File tools normalize paths with `path.resolve` and check realpaths to block directory traversal and symlink escapes outside `--home`.
- `cpanel_uapi` runs without a shell (`shell: false`) with strict module, function, and key validation.
- Use `--read-only` or `--no-shell` whenever full shell access is not needed.

## Repository Files

- `fik.mjs` — standalone Node.js 18+ CLI server and tunnel manager
- `install.sh` — POSIX one-line installer
- `uninstall.sh` — POSIX one-line uninstaller
- `start` — lightweight shim enabling `start fik`
- `uninstall` — lightweight shim enabling `uninstall fik`
- `app/`, `components/`, `lib/` — Next.js web console and CLI generator
