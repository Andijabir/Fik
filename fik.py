#!/usr/bin/env python3
"""fik v1.0.0 - Zero-dependency MCP + REST API host bridge over Cloudflare Quick Tunnel.
Requires Python 3.8+ (standard library only). Designed for cPanel, Plesk, DirectAdmin, and Linux/macOS shells.
"""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import os
import platform
import re
import secrets
import shutil
import signal
import socketserver
import stat
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VERSION = "1.0.0"
REPO_URL = "https://github.com/Andijabir/Fik"
FIK_DIR = Path.home() / ".fik"
BIN_DIR = FIK_DIR / "bin"
STATE_FILE = FIK_DIR / "state.json"
LOG_FILE = FIK_DIR / "fik.log"
SERVER_LOG_FILE = FIK_DIR / "server.log"
TUNNEL_LOG_FILE = FIK_DIR / "tunnel.log"
MAX_BODY_BYTES = 1024 * 1024
MAX_READ_BYTES = 512 * 1024
MAX_SHELL_OUTPUT = 128 * 1024


def ensure_dirs() -> None:
    FIK_DIR.mkdir(parents=True, exist_ok=True)
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(FIK_DIR, 0o700)
        os.chmod(BIN_DIR, 0o700)
    except OSError:
        pass


def read_state() -> dict[str, Any] | None:
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def write_state(state: dict[str, Any]) -> None:
    ensure_dirs()
    STATE_FILE.write_text(json.dumps(state, indent=2), encoding="utf-8")
    try:
        os.chmod(STATE_FILE, 0o600)
    except OSError:
        pass


def is_process_alive(pid: Any) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def kill_pid(pid: Any) -> None:
    if not is_process_alive(pid):
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return
    deadline = time.time() + 2.0
    while time.time() < deadline and is_process_alive(pid):
        time.sleep(0.05)
    if is_process_alive(pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def stop_existing_session() -> bool:
    state = read_state()
    if not state:
        return False
    had_live = is_process_alive(state.get("tunnelPid")) or is_process_alive(state.get("serverPid"))
    kill_pid(state.get("tunnelPid"))
    kill_pid(state.get("serverPid"))
    try:
        STATE_FILE.unlink()
    except OSError:
        pass
    return had_live


def sha256(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8")).digest()


def verify_bearer(headers: Any, expected_key: str) -> bool:
    auth = headers.get("Authorization") or ""
    alt = headers.get("X-Api-Key") or ""
    candidate = ""
    if isinstance(auth, str) and auth.lower().startswith("bearer "):
        candidate = auth[7:].strip()
    elif isinstance(alt, str):
        candidate = alt.strip()
    if not candidate:
        return False
    return hmac.compare_digest(sha256(candidate), sha256(expected_key))


def resolve_confined_path(root_dir: str, rel_path: str = ".") -> tuple[Path, Path]:
    real_root = Path(os.path.realpath(root_dir))
    rel = rel_path if isinstance(rel_path, str) and rel_path else "."
    candidate = Path(os.path.normpath(os.path.join(str(real_root), rel)))
    root_str = str(real_root)
    cand_str = str(candidate)
    if cand_str != root_str and not cand_str.startswith(root_str + os.sep):
        raise ValueError("Path escapes the configured host root directory.")

    probe = candidate
    while not probe.exists():
        parent = probe.parent
        if parent == probe:
            break
        probe = parent
    if probe.exists():
        real_probe = os.path.realpath(str(probe))
        if real_probe != root_str and not real_probe.startswith(root_str + os.sep):
            raise ValueError("Symlink escapes the configured host root directory.")

    return real_root, candidate


def get_tool_definitions(config: dict[str, Any]) -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = [
        {
            "name": "host_info",
            "description": "Return OS, hostname, Python version, root directory, disk usage, and active permission mode.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        },
        {
            "name": "fs_list",
            "description": "List files and directories inside the confined host root.",
            "inputSchema": {
                "type": "object",
                "properties": {"path": {"type": "string", "description": 'Relative path from host root (defaults to ".")'}},
                "additionalProperties": False,
            },
        },
        {
            "name": "fs_read",
            "description": "Read a UTF-8 file inside the confined host root (capped at 512 KB).",
            "inputSchema": {
                "type": "object",
                "properties": {"path": {"type": "string", "description": "Relative file path from host root"}},
                "required": ["path"],
                "additionalProperties": False,
            },
        },
    ]
    if not config["readOnly"]:
        tools.extend([
            {
                "name": "fs_write",
                "description": "Create or overwrite a UTF-8 file inside the confined host root.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": "Relative file path from host root"},
                        "content": {"type": "string", "description": "UTF-8 content to write"},
                    },
                    "required": ["path", "content"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "fs_delete",
                "description": "Delete a file or directory inside the confined host root.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": "Relative file or directory path"},
                        "recursive": {"type": "boolean", "description": "Allow deleting non-empty directories"},
                    },
                    "required": ["path"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "cpanel_uapi",
                "description": "Invoke cPanel UAPI directly (domains, SSL, databases, email, cron).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "module": {"type": "string", "description": "UAPI module name, e.g. DomainInfo"},
                        "func": {"type": "string", "description": "UAPI function name, e.g. list_domains"},
                        "args": {"type": "object", "description": "Key-value string parameters for UAPI"},
                    },
                    "required": ["module", "func"],
                    "additionalProperties": False,
                },
            },
        ])
    if not config["readOnly"] and not config["noShell"]:
        tools.append({
            "name": "shell_exec",
            "description": "Execute a shell command in the confined host root with timeout and output limits.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "Command string to run"},
                    "cwd": {"type": "string", "description": "Optional relative subdirectory"},
                    "timeoutMs": {"type": "number", "description": "Timeout in ms (default 30000, max 60000)"},
                },
                "required": ["command"],
                "additionalProperties": False,
            },
        })
    return tools


def run_host_info(config: dict[str, Any]) -> dict[str, Any]:
    disk = "unavailable"
    try:
        out = subprocess.check_output(["df", "-h", config["home"]], timeout=5, stderr=subprocess.DEVNULL)
        disk = out.decode("utf-8", errors="replace").strip()
    except Exception:
        pass
    mode = "read-only" if config["readOnly"] else "no-shell" if config["noShell"] else "full"
    return {
        "hostname": platform.node(),
        "platform": sys.platform,
        "arch": platform.machine(),
        "release": platform.release(),
        "runtime": f"python {platform.python_version()}",
        "home": config["home"],
        "mode": mode,
        "disk": disk,
    }


def run_fs_list(config: dict[str, Any], rel_path: str = ".") -> dict[str, Any]:
    real_root, target = resolve_confined_path(config["home"], rel_path)
    if not target.is_dir():
        raise ValueError("Target path is not a directory.")
    entries = []
    for entry in sorted(target.iterdir(), key=lambda p: p.name):
        size = 0
        mtime = None
        etype = "file"
        try:
            st = entry.lstat()
            size = st.st_size
            mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
            if stat.S_ISDIR(st.st_mode):
                etype = "dir"
            elif stat.S_ISLNK(st.st_mode):
                etype = "symlink"
        except OSError:
            pass
        entries.append({"name": entry.name, "type": etype, "size": size, "mtime": mtime})
    rel = os.path.relpath(str(target), str(real_root))
    return {"path": rel or ".", "entries": entries}


def run_fs_read(config: dict[str, Any], rel_path: Any) -> dict[str, Any]:
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise ValueError('Missing required "path" string.')
    real_root, target = resolve_confined_path(config["home"], rel_path)
    if not target.is_file():
        raise ValueError("Target path is not a regular file.")
    size = target.stat().st_size
    if size > MAX_READ_BYTES:
        raise ValueError(f"File exceeds {MAX_READ_BYTES} byte read limit.")
    return {
        "path": os.path.relpath(str(target), str(real_root)),
        "size": size,
        "content": target.read_text(encoding="utf-8", errors="replace"),
    }


def run_fs_write(config: dict[str, Any], rel_path: Any, content: Any) -> dict[str, Any]:
    if config["readOnly"]:
        raise ValueError("Server is running in --read-only mode.")
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise ValueError('Missing required "path" string.')
    if not isinstance(content, str):
        raise ValueError('Missing required "content" string.')
    encoded = content.encode("utf-8")
    if len(encoded) > MAX_BODY_BYTES:
        raise ValueError("Content exceeds 1 MB write limit.")
    real_root, target = resolve_confined_path(config["home"], rel_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(encoded)
    return {
        "ok": True,
        "path": os.path.relpath(str(target), str(real_root)),
        "bytesWritten": len(encoded),
    }


def run_fs_delete(config: dict[str, Any], rel_path: Any, recursive: bool = False) -> dict[str, Any]:
    if config["readOnly"]:
        raise ValueError("Server is running in --read-only mode.")
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise ValueError('Missing required "path" string.')
    real_root, target = resolve_confined_path(config["home"], rel_path)
    if target == real_root:
        raise ValueError("Refusing to delete the configured host root directory.")
    if not target.exists() and not target.is_symlink():
        raise ValueError("Path does not exist.")
    if target.is_dir() and not target.is_symlink():
        if recursive:
            shutil.rmtree(target)
        else:
            target.rmdir()
    else:
        target.unlink()
    return {"ok": True, "deleted": os.path.relpath(str(target), str(real_root))}


def run_cpanel_uapi(config: dict[str, Any], module_name: Any, func_name: Any, args_obj: Any = None) -> dict[str, Any]:
    if config["readOnly"]:
        raise ValueError("Server is running in --read-only mode.")
    if not isinstance(module_name, str) or not re.match(r"^[A-Za-z0-9_]+$", module_name):
        raise ValueError("Invalid cPanel UAPI module name.")
    if not isinstance(func_name, str) or not re.match(r"^[A-Za-z0-9_]+$", func_name):
        raise ValueError("Invalid cPanel UAPI function name.")
    uapi_bin = "/usr/bin/uapi" if os.path.exists("/usr/bin/uapi") else "uapi"
    argv = [uapi_bin, "--output=json", module_name, func_name]
    if isinstance(args_obj, dict):
        for k, v in args_obj.items():
            if not re.match(r"^[A-Za-z0-9_.-]+$", str(k)):
                raise ValueError(f"Invalid UAPI parameter key: {k}")
            argv.append(f"{k}={v}")
    proc = subprocess.run(argv, cwd=config["home"], capture_output=True, text=True, timeout=20, shell=False)
    parsed: Any
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError:
        parsed = proc.stdout[:MAX_SHELL_OUTPUT]
    result: dict[str, Any] = {"ok": proc.returncode == 0, "result": parsed}
    if proc.stderr.strip():
        result["stderr"] = proc.stderr.strip()[:MAX_SHELL_OUTPUT]
    return result


def run_shell_exec(config: dict[str, Any], command: Any, rel_cwd: str = ".", timeout_ms: Any = 30000) -> dict[str, Any]:
    if config["readOnly"] or config["noShell"]:
        raise ValueError("shell_exec is disabled in the current mode.")
    if not isinstance(command, str) or not command.strip():
        raise ValueError('Missing required "command" string.')
    if len(command) > 4000:
        raise ValueError("Command exceeds 4000 character limit.")
    _, cwd = resolve_confined_path(config["home"], rel_cwd or ".")
    try:
        clamped_ms = min(max(int(timeout_ms), 1000), 60000)
    except (TypeError, ValueError):
        clamped_ms = 30000
    env = dict(os.environ)
    env["HOME"] = config["home"]
    try:
        proc = subprocess.run(
            ["/bin/sh", "-c", command],
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=clamped_ms / 1000.0,
            shell=False,
        )
        stdout = proc.stdout[:MAX_SHELL_OUTPUT]
        stderr = proc.stderr[:MAX_SHELL_OUTPUT]
        truncated = len(proc.stdout) > MAX_SHELL_OUTPUT or len(proc.stderr) > MAX_SHELL_OUTPUT
        return {
            "ok": proc.returncode == 0,
            "exitCode": proc.returncode,
            "timedOut": False,
            "truncated": truncated,
            "stdout": stdout,
            "stderr": stderr,
        }
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return {
            "ok": False,
            "exitCode": None,
            "timedOut": True,
            "truncated": False,
            "stdout": out[:MAX_SHELL_OUTPUT],
            "stderr": err[:MAX_SHELL_OUTPUT],
        }


def execute_tool(config: dict[str, Any], name: str, args: dict[str, Any]) -> Any:
    if name == "host_info":
        return run_host_info(config)
    if name == "fs_list":
        return run_fs_list(config, args.get("path", "."))
    if name == "fs_read":
        return run_fs_read(config, args.get("path"))
    if name == "fs_write":
        return run_fs_write(config, args.get("path"), args.get("content"))
    if name == "fs_delete":
        return run_fs_delete(config, args.get("path"), bool(args.get("recursive", False)))
    if name == "cpanel_uapi":
        return run_cpanel_uapi(config, args.get("module"), args.get("func"), args.get("args"))
    if name == "shell_exec":
        return run_shell_exec(config, args.get("command"), args.get("cwd", "."), args.get("timeoutMs", 30000))
    raise ValueError(f"Unknown tool: {name}")


def handle_mcp_rpc(config: dict[str, Any], payload: Any) -> dict[str, Any] | None:
    if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request."}}
    req_id = payload.get("id")
    method = payload.get("method")
    params = payload.get("params") if isinstance(payload.get("params"), dict) else {}
    try:
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "fik-host", "version": VERSION},
                },
            }
        if method == "notifications/initialized":
            return None
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": get_tool_definitions(config)}}
        if method == "tools/call":
            args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            result = execute_tool(config, str(params.get("name", "")), args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(result, indent=2)}]},
            }
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
    except Exception as exc:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]},
        }


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(config: dict[str, Any]):
    class FikHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def send_json(self, status: int, data: Any) -> None:
            body = json.dumps(data, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length > MAX_BODY_BYTES:
                raise ValueError("Request body exceeds 1 MB limit.")
            raw = self.rfile.read(length) if length > 0 else b""
            if not raw.strip():
                return {}
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("JSON body must be an object.")
            return data

        def handle_request(self, method: str) -> None:
            parsed = urllib.parse.urlparse(self.path)
            pathname = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if pathname == "/health" and method == "GET":
                self.send_json(200, {"ok": True, "service": "fik"})
                return

            if not verify_bearer(self.headers, config["apiKey"]):
                self.send_json(401, {"error": "Unauthorized. Provide Authorization: Bearer <api_key>."})
                return

            try:
                if pathname == "/mcp":
                    if method == "GET":
                        self.send_json(200, {
                            "name": "fik-host",
                            "version": VERSION,
                            "transport": "streamable-http",
                            "tools": [t["name"] for t in get_tool_definitions(config)],
                        })
                        return
                    if method == "POST":
                        reply = handle_mcp_rpc(config, self.read_json())
                        if reply is None:
                            self.send_response(204)
                            self.end_headers()
                            return
                        self.send_json(200, reply)
                        return
                    self.send_json(405, {"error": "Use POST for MCP JSON-RPC requests."})
                    return

                if pathname == "/api/v1/host/info" and method == "GET":
                    self.send_json(200, run_host_info(config))
                elif pathname == "/api/v1/fs/list" and method == "GET":
                    self.send_json(200, run_fs_list(config, qs.get("path", ["."])[0]))
                elif pathname == "/api/v1/fs/read" and method == "GET":
                    self.send_json(200, run_fs_read(config, qs.get("path", [""])[0]))
                elif pathname == "/api/v1/fs/write" and method == "POST":
                    body = self.read_json()
                    self.send_json(200, run_fs_write(config, body.get("path"), body.get("content")))
                elif pathname == "/api/v1/fs/delete" and method == "DELETE":
                    body = self.read_json()
                    rel = body.get("path") or qs.get("path", [""])[0]
                    self.send_json(200, run_fs_delete(config, rel, bool(body.get("recursive", False))))
                elif pathname == "/api/v1/cpanel/uapi" and method == "POST":
                    body = self.read_json()
                    self.send_json(200, run_cpanel_uapi(config, body.get("module"), body.get("func"), body.get("args")))
                elif pathname == "/api/v1/shell/exec" and method == "POST":
                    body = self.read_json()
                    self.send_json(200, run_shell_exec(config, body.get("command"), body.get("cwd", "."), body.get("timeoutMs", 30000)))
                else:
                    self.send_json(404, {"error": "Not found."})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})

        def do_GET(self) -> None:
            self.handle_request("GET")

        def do_POST(self) -> None:
            self.handle_request("POST")

        def do_DELETE(self) -> None:
            self.handle_request("DELETE")

    return FikHandler


def download_binary(url: str, dest: Path) -> None:
    errors: list[str] = []
    try:
        req = urllib.request.Request(url, headers={"User-Agent": f"fik/{VERSION}"})
        with urllib.request.urlopen(req, timeout=180) as resp, open(dest, "wb") as out:
            shutil.copyfileobj(resp, out)
        return
    except Exception as exc:
        errors.append(f"urllib: {exc}")
        dest.unlink(missing_ok=True)

    for cmd in [
        ["curl", "-fL", "--show-error", "--connect-timeout", "20", "--retry", "2", url, "-o", str(dest)],
        ["wget", "-q", "--timeout=20", "--tries=2", "-O", str(dest), url],
    ]:
        try:
            subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=180)
            return
        except Exception as exc:
            detail = getattr(exc, "stderr", "") or str(exc)
            errors.append(f"{cmd[0]}: {str(detail).strip()}")
            dest.unlink(missing_ok=True)

    raise RuntimeError(
        "Failed to download cloudflared.\n"
        + "\n".join(f"  - {e}" for e in errors)
        + f"\nPlace the binary manually at {BIN_DIR / 'cloudflared'} and chmod +x it, or run \"start fik --no-tunnel\"."
    )


def resolve_cloudflared() -> str:
    on_path = shutil.which("cloudflared")
    if on_path:
        return on_path
    for candidate in [BIN_DIR / "cloudflared", Path.home() / ".local" / "bin" / "cloudflared", Path("/usr/local/bin/cloudflared")]:
        if candidate.exists():
            return str(candidate)

    sys_name = sys.platform
    machine = platform.machine().lower()
    if sys_name.startswith("linux") and machine in ("x86_64", "amd64"):
        asset = "cloudflared-linux-amd64"
    elif sys_name.startswith("linux") and machine in ("aarch64", "arm64"):
        asset = "cloudflared-linux-arm64"
    elif sys_name == "darwin" and machine in ("arm64", "aarch64"):
        asset = "cloudflared-darwin-arm64.tgz"
    elif sys_name == "darwin" and machine in ("x86_64", "amd64"):
        asset = "cloudflared-darwin-amd64.tgz"
    else:
        raise RuntimeError(f"Unsupported platform ({sys_name}/{machine}). Install cloudflared manually.")

    ensure_dirs()
    local_bin = BIN_DIR / "cloudflared"
    url = f"https://github.com/cloudflare/cloudflared/releases/latest/download/{asset}"
    print("[fik] cloudflared not found. Downloading binary (~40 MB) to ~/.fik/bin/...")
    if asset.endswith(".tgz"):
        tgz = BIN_DIR / f"{asset}.tmp"
        download_binary(url, tgz)
        try:
            with tarfile.open(tgz, "r:gz") as tf:
                tf.extractall(BIN_DIR)
        finally:
            tgz.unlink(missing_ok=True)
    else:
        tmp = BIN_DIR / "cloudflared.tmp"
        download_binary(url, tmp)
        if tmp.stat().st_size < 1024 * 1024:
            size = tmp.stat().st_size
            tmp.unlink(missing_ok=True)
            raise RuntimeError(f"Downloaded cloudflared file is unexpectedly small ({size} bytes).")
        os.chmod(tmp, 0o755)
        tmp.replace(local_bin)
    os.chmod(local_bin, 0o755)
    return str(local_bin)


def read_log_tail(file_path: Path, lines: int = 8) -> str:
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace").strip()
        if not text:
            return ""
        return "\n".join(text.splitlines()[-lines:])
    except Exception:
        return ""


def start_tunnel(cloudflared_bin: str, local_port: int) -> tuple[str, int]:
    # Redirect stdout/stderr to a regular file (never a pipe) so cloudflared cannot
    # hit SIGPIPE/EPIPE and exit after "start fik" returns to the shell prompt.
    with open(TUNNEL_LOG_FILE, "w", encoding="utf-8") as log_file:
        os.chmod(TUNNEL_LOG_FILE, 0o600)
        proc = subprocess.Popen(
            [cloudflared_bin, "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{local_port}"],
            stdin=subprocess.DEVNULL,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )

    pattern = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com", re.IGNORECASE)
    deadline = time.time() + 40.0
    tunnel_url = ""
    url_seen_at = 0.0

    while time.time() < deadline:
        try:
            text = TUNNEL_LOG_FILE.read_text(encoding="utf-8", errors="replace")
        except Exception:
            text = ""

        if not tunnel_url:
            match = pattern.search(text)
            if match:
                tunnel_url = match.group(0)
                url_seen_at = time.time()

        if tunnel_url and re.search(r"Registered tunnel connection", text, re.IGNORECASE):
            if proc.poll() is not None:
                tail = read_log_tail(TUNNEL_LOG_FILE)
                raise RuntimeError(f"cloudflared exited right after connecting." + (f"\n{tail}" if tail else ""))
            return tunnel_url, proc.pid

        if proc.poll() is not None:
            tail = read_log_tail(TUNNEL_LOG_FILE)
            raise RuntimeError(
                f"cloudflared exited early (code {proc.returncode}). Check ~/.fik/tunnel.log"
                + (f"\n{tail}" if tail else "")
            )

        if tunnel_url and (time.time() - url_seen_at) >= 15.0:
            return tunnel_url, proc.pid

        time.sleep(0.15)

    kill_pid(proc.pid)
    tail = read_log_tail(TUNNEL_LOG_FILE)
    raise RuntimeError(
        "Timed out waiting for Cloudflare tunnel URL. Check ~/.fik/tunnel.log"
        + (f"\n{tail}" if tail else "")
    )


def print_banner(state: dict[str, Any]) -> None:
    border = "-" * 68
    cfg = {
        "mcpServers": {
            "fik-host": {
                "type": "http",
                "url": state["mcpUrl"],
                "headers": {"Authorization": f"Bearer {state['apiKey']}"},
            }
        }
    }
    print("")
    print(border)
    print("fik is live. Paste this into your AI agent to install the MCP:")
    print(border)
    print(f"MCP URL:  {state['mcpUrl']}")
    print(f"API URL:  {state['apiUrl']}")
    print(f"API Key:  {state['apiKey']}")
    print(f"Header:   Authorization: Bearer {state['apiKey']}")
    print(f"Mode:     {state['mode']}  |  Root: {state['home']}")
    print("")
    print("Agent Config (JSON):")
    print(json.dumps(cfg, indent=2))
    print(border)
    print("Link expired? Just run `start fik` again for a new key & tunnel.")
    print("Stop anytime with: fik stop   |   Check status with: fik status")
    print("")


def parse_args(argv: list[str]) -> tuple[str, dict[str, Any]]:
    args = argv[1:]
    command = "start"
    flags: dict[str, Any] = {
        "readOnly": False,
        "noShell": False,
        "noTunnel": False,
        "showKey": False,
        "port": 0,
        "home": str(Path.home()),
        "key": "",
    }
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in ("start", "stop", "status", "restart", "uninstall", "help", "serve", "version"):
            command = tok
        elif tok == "fik":
            pass
        elif tok == "--read-only":
            flags["readOnly"] = True
        elif tok == "--no-shell":
            flags["noShell"] = True
        elif tok == "--no-tunnel":
            flags["noTunnel"] = True
        elif tok == "--show-key":
            flags["showKey"] = True
        elif tok == "--port" and i + 1 < len(args):
            i += 1
            p = int(args[i])
            if p < 0 or p > 65535:
                raise ValueError("Invalid --port value. Use 0-65535.")
            flags["port"] = p
        elif tok == "--home" and i + 1 < len(args):
            i += 1
            flags["home"] = os.path.abspath(args[i])
        elif tok == "--key" and i + 1 < len(args):
            i += 1
            flags["key"] = args[i]
        elif tok in ("-h", "--help"):
            command = "help"
        elif tok in ("-v", "--version"):
            command = "version"
        else:
            raise ValueError(f'Unknown argument: {tok}. Run "fik help" for usage.')
        i += 1
    return command, flags


def run_serve(flags: dict[str, Any]) -> None:
    api_key = flags["key"] or f"fik_{secrets.token_urlsafe(24)}"
    config = {
        "apiKey": api_key,
        "readOnly": flags["readOnly"],
        "noShell": flags["noShell"],
        "home": flags["home"],
    }
    server = ThreadedHTTPServer(("127.0.0.1", flags["port"]), make_handler(config))
    actual_port = server.server_address[1]
    sys.stdout.write(json.dumps({"ready": True, "port": actual_port, "pid": os.getpid()}) + "\n")
    sys.stdout.flush()
    server.serve_forever()


def run_start(flags: dict[str, Any]) -> None:
    ensure_dirs()
    if stop_existing_session():
        print("[fik] Stopped previous session.")

    api_key = f"fik_{secrets.token_urlsafe(24)}"
    mode = "read-only" if flags["readOnly"] else "no-shell" if flags["noShell"] else "full"
    script_path = os.path.abspath(__file__)
    child_args = [sys.executable, script_path, "serve", "--port", str(flags["port"]), "--home", flags["home"], "--key", api_key]
    if flags["readOnly"]:
        child_args.append("--read-only")
    if flags["noShell"]:
        child_args.append("--no-shell")

    with open(SERVER_LOG_FILE, "w", encoding="utf-8") as srv_log, open(LOG_FILE, "a", encoding="utf-8") as err_log:
        os.chmod(SERVER_LOG_FILE, 0o600)
        server_proc = subprocess.Popen(
            child_args,
            stdin=subprocess.DEVNULL,
            stdout=srv_log,
            stderr=err_log,
            start_new_session=True,
        )

    info: dict[str, Any] | None = None
    deadline = time.time() + 10.0
    while time.time() < deadline:
        try:
            text = SERVER_LOG_FILE.read_text(encoding="utf-8", errors="replace")
        except Exception:
            text = ""
        nl = text.find("\n")
        if nl >= 0:
            info = json.loads(text[:nl])
            break
        if server_proc.poll() is not None:
            tail = read_log_tail(LOG_FILE)
            raise RuntimeError("Server exited early. Check ~/.fik/fik.log" + (f"\n{tail}" if tail else ""))
        time.sleep(0.05)
    if info is None:
        kill_pid(server_proc.pid)
        raise RuntimeError("Timed out starting local fik API/MCP server.")
    print(f"[fik] Local API + MCP server running on http://127.0.0.1:{info['port']}")

    tunnel_url = f"http://127.0.0.1:{info['port']}"
    tunnel_pid: int | None = None
    if not flags["noTunnel"]:
        try:
            cf_bin = resolve_cloudflared()
            print("[fik] Opening temporary Cloudflare quick tunnel...")
            tunnel_url, tunnel_pid = start_tunnel(cf_bin, info["port"])
        except Exception:
            kill_pid(info["pid"])
            raise

    state = {
        "version": VERSION,
        "runtime": "python",
        "serverPid": info["pid"],
        "tunnelPid": tunnel_pid,
        "port": info["port"],
        "home": flags["home"],
        "mode": mode,
        "tunnelUrl": tunnel_url,
        "mcpUrl": f"{tunnel_url}/mcp",
        "apiUrl": f"{tunnel_url}/api/v1",
        "apiKey": api_key,
        "startedAt": datetime.now(timezone.utc).isoformat(),
    }
    write_state(state)
    print_banner(state)


def remove_if_matches(file_path: Path, marker: str | None) -> bool:
    try:
        if not file_path.exists():
            return False
        if marker and marker not in file_path.read_text(encoding="utf-8", errors="ignore"):
            return False
        file_path.unlink()
        return True
    except OSError:
        return False


def run_uninstall() -> None:
    if stop_existing_session():
        print("[fik] Stopped running server and tunnel.")
    bin_dir = Path.home() / ".local" / "bin"
    if FIK_DIR.exists():
        shutil.rmtree(FIK_DIR, ignore_errors=True)
        print(f"[fik] Removed {FIK_DIR}")
    if remove_if_matches(bin_dir / "start", "# fik-start-shim"):
        print(f"[fik] Removed {bin_dir / 'start'}")
    if remove_if_matches(bin_dir / "uninstall", "# fik-uninstall-shim"):
        print(f"[fik] Removed {bin_dir / 'uninstall'}")
    if remove_if_matches(bin_dir / "fik", None):
        print(f"[fik] Removed {bin_dir / 'fik'}")
    print("[fik] Uninstalled cleanly.")


def print_help() -> None:
    print(f"""fik v{VERSION} (python) - Instant MCP + REST API bridge for your web host
Repo: {REPO_URL}

Usage:
  start fik [options]     Start (or restart with new key & tunnel)
  fik start [options]     Same as "start fik"
  fik restart [options]   Rotate API key and open a fresh tunnel
  fik stop                Stop running server and tunnel
  fik status [--show-key] Check active tunnel status
  uninstall fik           Stop fik and remove CLI files and state
  fik uninstall           Same as "uninstall fik"
  fik version             Print version

Options:
  --read-only             Only allow host_info, fs_list, and fs_read
  --no-shell              Allow files & cPanel UAPI, disable shell_exec
  --port <number>         Bind local server to a specific port on 127.0.0.1
  --home <dir>            Confine file operations to <dir> (default: $HOME)
  --no-tunnel             Run local API + MCP server without Cloudflare Tunnel""")


def main() -> None:
    cmd, flags = parse_args(sys.argv)
    if cmd == "version":
        print(f"fik v{VERSION} (python)")
    elif cmd == "help":
        print_help()
    elif cmd == "serve":
        run_serve(flags)
    elif cmd == "stop":
        print("[fik] Stopped running server and tunnel." if stop_existing_session() else "[fik] No active session found.")
    elif cmd == "uninstall":
        run_uninstall()
    elif cmd == "status":
        state = read_state()
        if not state or not is_process_alive(state.get("serverPid")):
            print('[fik] Not running. Run "start fik" to spin up a new API + MCP tunnel.')
            sys.exit(1)
        t_pid = state.get("tunnelPid")
        t_status = "active" if is_process_alive(t_pid) else ('down (run "start fik" to renew)' if t_pid else "local-only")
        print(f"[fik] Running (mode: {state['mode']}, root: {state['home']})")
        print(f"      MCP URL: {state['mcpUrl']}")
        print(f"      API URL: {state['apiUrl']}")
        print(f"      Tunnel:  {t_status}")
        print(f"      Started: {state['startedAt']}")
        print(f"      API Key: {state['apiKey']}" if flags["showKey"] else "      API Key: (hidden — pass --show-key to display)")
    else:
        run_start(flags)


if __name__ == "__main__":
    try:
        main()
    except Exception as err:
        print(f"[fik] Error: {err}", file=sys.stderr)
        sys.exit(1)
