#!/usr/bin/env python3
"""fik v1.5.1 - Zero-dependency MCP + REST API host bridge over Cloudflare Quick Tunnel.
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
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VERSION = "1.5.1"
REPO_URL = "https://github.com/Andijabir/Fik"
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(line_buffering=True)
        sys.stderr.reconfigure(line_buffering=True)
    except Exception:
        pass
FIK_DIR = Path.home() / ".fik"
BIN_DIR = FIK_DIR / "bin"
STATE_FILE = FIK_DIR / "state.json"
LOG_FILE = FIK_DIR / "fik.log"
SERVER_LOG_FILE = FIK_DIR / "server.log"
TUNNEL_LOG_FILE = FIK_DIR / "tunnel.log"
BG_LOG_FILE = FIK_DIR / "bg.log"
AUDIT_LOG_FILE = FIK_DIR / "audit.log"
BG_STATUS_FILE = FIK_DIR / "bg-status.json"
BG_SESSION_NAME = "fik-session"
KA_SESSION_NAME = "fik-keepalive"
MAX_BODY_BYTES = 1024 * 1024
MAX_READ_BYTES = 512 * 1024
MAX_SHELL_OUTPUT = 128 * 1024
MAX_SEARCH_FILES = 2000
MAX_ACTIVITY_LOGS = 200
UI_SESSION_TTL_SEC = 24 * 60 * 60
UI_MIN_PASSWORD_LEN = 6
UI_STARTUP_CODE_TTL_SEC = 5 * 60
UI_LOCKOUT_THRESHOLD = 5
UI_LOCKOUT_RESET_WINDOW_SEC = 15 * 60
DEFAULT_MAX_LIFETIME_MIN = 240
MAX_LIFETIME_LIMIT_MIN = 1440
NO_SUDO_RE = re.compile(r"(?:^|[;&|(\n`]\s*)(sudo|su|doas|pkexec|visudo)(?=\s|$|[;&|)])", re.IGNORECASE)
NO_ROOT_CMD_RE = re.compile(
    r"(?:^|[;&|(\n`]\s*)(chown|useradd|usermod|userdel|groupadd|passwd|mount|umount|systemctl|service|iptables|ufw|apt|apt-get|yum|dnf|apk|pacman|reboot|shutdown|poweroff|mkfs(?:\.[a-z0-9]+)?|fdisk)(?=\s|$|[;&|)])",
    re.IGNORECASE,
)
NO_ROOT_SYS_PATH_RE = re.compile(r"(?:\s|^)(/etc|/boot|/sbin|/proc|/sys|/dev/(?:sd|nvme|vd|hd))(?:/|\s|$)", re.IGNORECASE)
NO_ROOT_RM_ROOT_RE = re.compile(r"(rm\s+[^\n]*\s+/(?:\s|$|\*))", re.IGNORECASE)
SAFE_SYSINFO_TARGET_RE = re.compile(r"/(?:etc/os-release|proc/(?:meminfo|cpuinfo|version|uptime|loadavg))(?=\s|$|[;&|)])", re.IGNORECASE)
SAFE_SYSINFO_WRITE_RE = re.compile(
    r"(?:>\s*/(?:etc/os-release|proc/(?:meminfo|cpuinfo|version|uptime|loadavg)))|(?:(?:^|[;&|(\n`]\s*)(?:tee|rm|mv|cp|chmod|chown|truncate|dd|ln|sed\s+-i)\b[^;&|\n]*/(?:etc/os-release|proc/(?:meminfo|cpuinfo|version|uptime|loadavg)))",
    re.IGNORECASE,
)
SAFE_SYSTEMCTL_VERSION_RE = re.compile(r"(?:^|[;&|(\n`]\s*)systemctl\s+--version(?=\s|$|[;&|)])", re.IGNORECASE)
SKIP_SEARCH_DIRS = {"node_modules", ".git", ".hg", ".svn"}


def is_running_as_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def get_effective_user(config: dict[str, Any]) -> str:
    if is_running_as_root():
        return "nobody" if config.get("noRoot") else "root"
    try:
        import pwd
        return pwd.getpwuid(os.getuid()).pw_name
    except Exception:
        return str(os.getuid()) if hasattr(os, "getuid") else "unknown"


def is_world_accessible_dir(dir_path: str) -> bool:
    try:
        st = os.stat(dir_path)
        return stat.S_ISDIR(st.st_mode) and (st.st_mode & 0o005) == 0o005
    except OSError:
        return False


def is_dir_writable_by_ids(dir_path: str, uid: int, gid: int) -> bool:
    try:
        st = os.stat(dir_path)
        if not stat.S_ISDIR(st.st_mode):
            return False
        mode = stat.S_IMODE(st.st_mode)
        if st.st_uid == uid and (mode & 0o300) == 0o300:
            return True
        if st.st_gid == gid and (mode & 0o030) == 0o030:
            return True
        return (mode & 0o003) == 0o003
    except OSError:
        return False


def is_host_root_writable(config: dict[str, Any]) -> bool:
    home = str(config.get("home") or "")
    if not home:
        return False
    if is_running_as_root() and bool(config.get("noRoot")):
        drop = resolve_unprivileged_ids()
        return is_dir_writable_by_ids(home, int(drop["uid"]), int(drop["gid"]))
    return os.access(home, os.W_OK | os.X_OK)


def ensure_writable_workspace(drop: dict[str, Any]) -> str:
    preferred = "/tmp/fik-workspace"
    uid = int(drop["uid"])
    gid = int(drop["gid"])
    try:
        if os.path.lexists(preferred):
            lst = os.lstat(preferred)
            if not stat.S_ISLNK(lst.st_mode) and stat.S_ISDIR(lst.st_mode) and lst.st_uid in (0, uid):
                os.chown(preferred, uid, gid)
                os.chmod(preferred, 0o700)
                return preferred
        else:
            os.mkdir(preferred, 0o700)
            os.chown(preferred, uid, gid)
            os.chmod(preferred, 0o700)
            return preferred
    except OSError:
        pass
    try:
        unique_dir = tempfile.mkdtemp(prefix="fik-workspace-", dir="/tmp")
        os.chown(unique_dir, uid, gid)
        os.chmod(unique_dir, 0o700)
        return unique_dir
    except OSError:
        return ""


def resolve_default_host_root(no_root: bool, read_only: bool) -> str:
    homedir = str(Path.home())
    if is_running_as_root() and no_root and os.path.abspath(homedir) == "/root":
        cwd = os.path.abspath(os.getcwd())
        candidate = ""
        if cwd != "/" and cwd != "/root" and not cwd.startswith("/root/") and is_world_accessible_dir(cwd):
            candidate = cwd
        elif is_world_accessible_dir("/content"):
            candidate = "/content"
        elif is_world_accessible_dir("/tmp"):
            candidate = "/tmp"
        if not read_only:
            drop = resolve_unprivileged_ids()
            if not candidate or candidate == "/tmp" or not is_dir_writable_by_ids(candidate, int(drop["uid"]), int(drop["gid"])):
                ws = ensure_writable_workspace(drop)
                if ws:
                    return ws
        if candidate:
            return candidate
    return homedir


def resolve_unprivileged_ids() -> dict[str, Any]:
    try:
        passwd = Path("/etc/passwd").read_text(encoding="utf-8", errors="ignore")
        for line in passwd.splitlines():
            parts = line.split(":")
            if parts[0] == "nobody" and len(parts) >= 6:
                try:
                    uid = int(parts[2])
                    gid = int(parts[3])
                except ValueError:
                    continue
                if uid > 0 and gid > 0:
                    return {"user": "nobody", "uid": uid, "gid": gid, "home": parts[5] or "/nonexistent"}
    except OSError:
        pass
    return {"user": "nobody", "uid": 65534, "gid": 65534, "home": "/nonexistent"}


def build_safe_child_env(config: dict[str, Any], drop: dict[str, Any] | None) -> dict[str, str]:
    path_val = os.environ.get("PATH") or "/usr/local/bin:/usr/bin:/bin"
    if drop:
        return {
            "PATH": path_val,
            "HOME": str(drop["home"]),
            "USER": str(drop["user"]),
            "LOGNAME": str(drop["user"]),
            "LANG": os.environ.get("LANG") or "C.UTF-8",
        }
    env = dict(os.environ)
    env["HOME"] = str(config["home"])
    env.pop("FIK_API_KEY", None)
    env.pop("FIK_UI_PASSWORD", None)
    return env


def get_drop_ids_if_needed(config: dict[str, Any]) -> dict[str, Any] | None:
    return resolve_unprivileged_ids() if (is_running_as_root() and bool(config.get("noRoot"))) else None


def drop_subprocess_kwargs(drop: dict[str, Any] | None) -> dict[str, Any]:
    if not drop:
        return {}
    uid = int(drop["uid"])
    gid = int(drop["gid"])
    if sys.version_info >= (3, 9):
        return {"user": uid, "group": gid, "extra_groups": []}

    def _preexec() -> None:
        if hasattr(os, "setgroups"):
            os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)

    return {"preexec_fn": _preexec}


def parse_max_lifetime_sec(flags: dict[str, Any] | None = None) -> int:
    raw_env = os.environ.get("FIK_MAX_LIFETIME_SEC") or ""
    if raw_env:
        try:
            env_sec = float(raw_env)
            if 0 < env_sec <= MAX_LIFETIME_LIMIT_MIN * 60:
                return max(1, int(env_sec))
        except ValueError:
            pass
    mins = DEFAULT_MAX_LIFETIME_MIN
    if flags and flags.get("maxLifetimeMin"):
        try:
            mins = int(flags["maxLifetimeMin"])
        except (TypeError, ValueError):
            mins = DEFAULT_MAX_LIFETIME_MIN
    return min(max(mins, 1), MAX_LIFETIME_LIMIT_MIN) * 60


def parse_startup_code_ttl_sec() -> int:
    raw_env = os.environ.get("FIK_STARTUP_CODE_TTL_SEC") or ""
    if raw_env:
        try:
            env_sec = float(raw_env)
            if 0 < env_sec <= 3600:
                return max(1, int(env_sec))
        except ValueError:
            pass
    return UI_STARTUP_CODE_TTL_SEC


FS_WORKER_PY = r"""
import json, os, shutil, stat, sys
from datetime import datetime, timezone
from pathlib import Path

SKIP = {"node_modules", ".git", ".hg", ".svn"}
req = json.loads(sys.stdin.read())

def confine(root_dir, rel="."):
    real_root = Path(os.path.realpath(root_dir))
    r = rel if isinstance(rel, str) and rel else "."
    candidate = Path(os.path.normpath(os.path.join(str(real_root), r)))
    root_str = str(real_root)
    cand_str = str(candidate)
    if cand_str != root_str and not cand_str.startswith(root_str + os.sep):
        raise ValueError(f"Path escapes the configured host root directory ({root_str}). Pass --home <dir> to change it.")
    probe = candidate
    while not os.path.lexists(str(probe)):
        parent = probe.parent
        if parent == probe:
            break
        probe = parent
    if os.path.lexists(str(probe)):
        if probe.is_symlink() and not os.path.exists(str(probe)):
            raise ValueError(f"Symlink target cannot be verified inside the configured host root directory ({root_str}). Pass --home <dir> to change it.")
        try:
            real_probe = os.path.realpath(str(probe))
        except OSError as exc:
            raise ValueError(f"Symlink target cannot be verified inside the configured host root directory ({root_str}). Pass --home <dir> to change it.") from exc
        if real_probe != root_str and not real_probe.startswith(root_str + os.sep):
            raise ValueError(f"Symlink escapes the configured host root directory ({root_str}). Pass --home <dir> to change it.")
    return real_root, candidate

def run():
    op = req["op"]
    home = req["home"]
    args = req["args"]
    limits = req["limits"]
    if op == "fs_list":
        real_root, target = confine(home, args.get("path") or ".")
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
        return {"path": os.path.relpath(str(target), str(real_root)) or ".", "entries": entries}
    if op == "fs_read":
        real_root, target = confine(home, args.get("path"))
        if not target.is_file():
            raise ValueError("Target path is not a regular file.")
        size = target.stat().st_size
        if size > limits["maxReadBytes"]:
            raise ValueError("File exceeds read limit.")
        return {
            "path": os.path.relpath(str(target), str(real_root)),
            "size": size,
            "content": target.read_text(encoding="utf-8", errors="replace"),
        }
    if op == "fs_write":
        real_root, target = confine(home, args.get("path"))
        encoded = args["content"].encode("utf-8")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(encoded)
        return {"ok": True, "path": os.path.relpath(str(target), str(real_root)), "bytesWritten": len(encoded)}
    if op == "fs_patch":
        real_root, target = confine(home, args.get("path"))
        if not target.is_file():
            raise ValueError("Target path is not a regular file.")
        if target.stat().st_size > limits["maxBodyBytes"]:
            raise ValueError("File exceeds 1 MB patch limit.")
        original = target.read_text(encoding="utf-8")
        search = args["search"]
        replace = args["replace"]
        replace_all = bool(args.get("replaceAll"))
        count = original.count(search)
        if count == 0:
            raise ValueError("Search text was not found in target file.")
        if count > 1 and not replace_all:
            raise ValueError(f"Search text matched {count} times. Provide more context or pass replaceAll: true.")
        updated = original.replace(search, replace) if replace_all else original.replace(search, replace, 1)
        encoded = updated.encode("utf-8")
        if len(encoded) > limits["maxBodyBytes"]:
            raise ValueError("Patched file exceeds 1 MB size limit.")
        target.write_bytes(encoded)
        return {"ok": True, "path": os.path.relpath(str(target), str(real_root)), "replacements": count if replace_all else 1}
    if op == "fs_delete":
        real_root, target = confine(home, args.get("path"))
        if target == real_root:
            raise ValueError("Refusing to delete the configured host root directory.")
        if not target.exists() and not target.is_symlink():
            raise ValueError("Path does not exist.")
        if target.is_dir() and not target.is_symlink():
            if args.get("recursive"):
                shutil.rmtree(target)
            else:
                target.rmdir()
        else:
            target.unlink()
        return {"ok": True, "deleted": os.path.relpath(str(target), str(real_root))}
    if op == "fs_search":
        query = str(args.get("query") or "")
        needle = query.lower()
        try:
            limit = min(max(int(args.get("maxResults") or 50), 1), 200)
        except (TypeError, ValueError):
            limit = 50
        search_content = bool(args.get("searchContent"))
        real_root, target = confine(home, args.get("path") or ".")
        if not target.is_dir():
            raise ValueError("Search target path is not a directory.")
        matches = []
        scanned = 0
        truncated = False
        stack = [target]
        while stack and len(matches) < limit and scanned < limits["maxSearchFiles"]:
            current = stack.pop()
            try:
                entries = sorted(current.iterdir(), key=lambda p: p.name)
            except OSError:
                continue
            for entry in entries:
                if len(matches) >= limit or scanned >= limits["maxSearchFiles"]:
                    truncated = True
                    break
                if entry.is_symlink():
                    continue
                if entry.is_dir():
                    if entry.name not in SKIP:
                        stack.append(entry)
                    continue
                if not entry.is_file():
                    continue
                scanned += 1
                rel = os.path.relpath(str(entry), str(real_root))
                name_hit = needle in entry.name.lower()
                content_hit = None
                if search_content:
                    try:
                        if entry.stat().st_size <= limits["maxReadBytes"]:
                            raw = entry.read_bytes()
                            if b"\x00" not in raw[:1024]:
                                for idx, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), start=1):
                                    if needle in line.lower():
                                        content_hit = {"line": idx, "snippet": line[:200]}
                                        break
                    except OSError:
                        pass
                if name_hit or content_hit:
                    item = {"path": rel, "matchType": "both" if (name_hit and content_hit) else ("name" if name_hit else "content")}
                    if content_hit:
                        item.update(content_hit)
                    matches.append(item)
        if stack and scanned >= limits["maxSearchFiles"]:
            truncated = True
        return {"query": query, "path": os.path.relpath(str(target), str(real_root)) or ".", "contentSearch": search_content, "matches": matches, "scanned": scanned, "truncated": truncated}
    if op == "log_tail":
        try:
            count = min(max(int(args.get("lines") or 50), 1), 500)
        except (TypeError, ValueError):
            count = 50
        real_root, target = confine(home, args["path"])
        if not target.is_file():
            raise ValueError("Target path is not a regular file.")
        size = target.stat().st_size
        start = max(0, size - 256 * 1024)
        with open(target, "rb") as fh:
            fh.seek(start)
            chunk = fh.read()
        all_lines = chunk.decode("utf-8", errors="replace").splitlines()
        return {"source": os.path.relpath(str(target), str(real_root)), "lines": count, "exists": True, "content": "\n".join(all_lines[-count:])}
    raise ValueError(f"Unknown worker op: {op}")

try:
    sys.stdout.write(json.dumps({"ok": True, "result": run()}))
except PermissionError as exc:
    msg = str(exc)
    sys.stdout.write(json.dumps({"ok": False, "error": f"{msg} (host root: {req['home']}, effective user: nobody; pass --home <dir> to change it or disable no-root)"}))
except Exception as exc:
    sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}))
"""


def run_fs_op_as_dropped(config: dict[str, Any], op: str, args: dict[str, Any]) -> Any:
    drop = resolve_unprivileged_ids()
    payload = json.dumps({
        "op": op,
        "home": config["home"],
        "args": args,
        "limits": {
            "maxBodyBytes": MAX_BODY_BYTES,
            "maxReadBytes": MAX_READ_BYTES,
            "maxSearchFiles": MAX_SEARCH_FILES,
        },
    })
    kwargs = drop_subprocess_kwargs(drop)
    proc = subprocess.run(
        [sys.executable, "-c", FS_WORKER_PY],
        input=payload,
        env=build_safe_child_env(config, drop),
        capture_output=True,
        text=True,
        timeout=15,
        shell=False,
        **kwargs,
    )
    try:
        parsed = json.loads(proc.stdout or "")
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Dropped-privilege worker returned invalid output: {(proc.stderr or '').strip()[:200]}") from exc
    if not isinstance(parsed, dict) or not parsed.get("ok"):
        raise ValueError(str(parsed.get("error") if isinstance(parsed, dict) else "Operation denied under dropped privileges (noRoot)."))
    return parsed["result"]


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


def stop_background_session(state: dict[str, Any]) -> None:
    mode = state.get("backgroundMode")
    if not mode:
        return
    session = str(state.get("sessionName") or BG_SESSION_NAME)
    if mode == "tmux":
        try:
            subprocess.Popen(["tmux", "kill-session", "-t", session], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            pass
    elif mode == "screen":
        try:
            subprocess.Popen(["screen", "-S", session, "-X", "quit"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            pass


def stop_existing_session() -> bool:
    state = read_state()
    if not state:
        return False
    had_live = (
        is_process_alive(state.get("tunnelPid"))
        or is_process_alive(state.get("serverPid"))
        or is_process_alive(state.get("workerPid"))
    )
    kill_pid(state.get("workerPid"))
    kill_pid(state.get("keepalivePid"))
    kill_pid(state.get("tunnelPid"))
    kill_pid(state.get("serverPid"))
    stop_background_session(state)
    for cmd in (["tmux", "kill-session", "-t", KA_SESSION_NAME], ["screen", "-S", KA_SESSION_NAME, "-X", "quit"]):
        try:
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            pass
    for f in (STATE_FILE, BG_STATUS_FILE):
        try:
            f.unlink()
        except OSError:
            pass
    return had_live


def sha256(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8")).digest()


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def generate_api_key() -> str:
    return f"fik_{secrets.token_hex(18)}"


def generate_ui_password() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_ui_password(salt: str, password: str) -> str:
    return sha256_hex(f"{salt}:{password}")


def verify_ui_password(runtime: dict[str, Any], candidate: Any) -> bool:
    if not isinstance(candidate, str) or not candidate:
        return False
    actual = hash_ui_password(str(runtime["uiSalt"]), candidate)
    return hmac.compare_digest(sha256(actual), sha256(str(runtime["uiPassHash"])))


def parse_cookies(headers: Any) -> dict[str, str]:
    raw = headers.get("Cookie") or ""
    out: dict[str, str] = {}
    if not isinstance(raw, str):
        return out
    for part in raw.split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def is_https_request(headers: Any) -> bool:
    xfp = str(headers.get("X-Forwarded-Proto") or "").lower()
    if "https" in xfp:
        return True
    cfv = str(headers.get("CF-Visitor") or "").lower()
    return "https" in cfv


def get_ui_session(headers: Any, runtime: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    token = parse_cookies(headers).get("fik_ui", "")
    if not token:
        return None
    with runtime["lock"]:
        sess = runtime["uiSessions"].get(token)
        if not sess:
            return None
        if time.time() > float(sess["expiresAt"]):
            runtime["uiSessions"].pop(token, None)
            return None
        return token, dict(sess)


def check_global_lockout(runtime: dict[str, Any]) -> int:
    now = time.time()
    with runtime["lock"]:
        lock_until = float(runtime.get("lockUntil") or 0.0)
        if lock_until and now < lock_until:
            return max(1, int((lock_until - now) + 0.999))
        last_fail = float(runtime.get("lastFailAt") or 0.0)
        if last_fail and (now - last_fail) > UI_LOCKOUT_RESET_WINDOW_SEC:
            runtime["failCount"] = 0
            runtime["lockUntil"] = 0.0
    return 0


def record_global_auth_failure(runtime: dict[str, Any]) -> int:
    now = time.time()
    with runtime["lock"]:
        last_fail = float(runtime.get("lastFailAt") or 0.0)
        lock_until = float(runtime.get("lockUntil") or 0.0)
        if last_fail and (now - last_fail) > UI_LOCKOUT_RESET_WINDOW_SEC and now >= lock_until:
            runtime["failCount"] = 0
        count = int(runtime.get("failCount") or 0) + 1
        runtime["failCount"] = count
        runtime["lastFailAt"] = now
        if count >= 15:
            runtime["lockUntil"] = now + 900.0
        elif count >= 10:
            runtime["lockUntil"] = now + 300.0
        elif count >= UI_LOCKOUT_THRESHOLD:
            runtime["lockUntil"] = now + 60.0
        new_until = float(runtime.get("lockUntil") or 0.0)
        if new_until > now:
            return max(1, int((new_until - now) + 0.999))
    return 0


def reset_global_auth_failures(runtime: dict[str, Any]) -> None:
    with runtime["lock"]:
        runtime["failCount"] = 0
        runtime["lockUntil"] = 0.0
        runtime["lastFailAt"] = 0.0


def current_mode_label(config: dict[str, Any]) -> str:
    if config.get("readOnly"):
        return "read-only"
    if config.get("noShell"):
        return "no-shell"
    extras = []
    if config.get("noSudo"):
        extras.append("no-sudo")
    if config.get("noRoot"):
        extras.append("no-root")
    return f"full ({', '.join(extras)})" if extras else "full"


def check_shell_policy(config: dict[str, Any], command: str) -> str:
    if config.get("noSudo"):
        sudo_match = NO_SUDO_RE.search(command)
        if sudo_match:
            return f"Command blocked by no-sudo policy (matched command: {sudo_match.group(1)})."
    if config.get("noRoot"):
        sanitized = SAFE_SYSTEMCTL_VERSION_RE.sub(lambda m: re.sub(r"systemctl\s+--version", "true", m.group(0), flags=re.IGNORECASE), command)
        if SAFE_SYSINFO_WRITE_RE.search(command):
            return "Command blocked by no-root policy (matched write to protected system path)."
        sanitized = SAFE_SYSINFO_TARGET_RE.sub("__SAFE_SYSINFO__", sanitized)
        cmd_match = NO_ROOT_CMD_RE.search(sanitized)
        if cmd_match:
            return f"Command blocked by no-root policy (matched command: {cmd_match.group(1)})."
        path_match = NO_ROOT_SYS_PATH_RE.search(sanitized)
        if path_match:
            return f"Command blocked by no-root policy (matched path: {path_match.group(1)})."
        if NO_ROOT_RM_ROOT_RE.search(sanitized):
            return "Command blocked by no-root policy (matched pattern: rm /)."
        home_norm = os.path.abspath(str(config.get("home") or Path.home()))
        if home_norm != "/root" and not home_norm.startswith("/root/") and re.search(r"(?:^|\s)/root(?:/|\s|$)", sanitized):
            return f"Command blocked by no-root policy (matched path: /root outside host root {home_norm})."
    return ""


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
        raise ValueError(f"Path escapes the configured host root directory ({root_str}). Pass --home <dir> to change it.")

    probe = candidate
    while not os.path.lexists(str(probe)):
        parent = probe.parent
        if parent == probe:
            break
        probe = parent
    if os.path.lexists(str(probe)):
        if probe.is_symlink() and not os.path.exists(str(probe)):
            raise ValueError(f"Symlink target cannot be verified inside the configured host root directory ({root_str}). Pass --home <dir> to change it.")
        try:
            real_probe = os.path.realpath(str(probe))
        except OSError as exc:
            raise ValueError(f"Symlink target cannot be verified inside the configured host root directory ({root_str}). Pass --home <dir> to change it.") from exc
        if real_probe != root_str and not real_probe.startswith(root_str + os.sep):
            raise ValueError(f"Symlink escapes the configured host root directory ({root_str}). Pass --home <dir> to change it.")

    return real_root, candidate


def get_tool_definitions(config: dict[str, Any]) -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = [
        {
            "name": "host_info",
            "description": "Return OS, hostname, Python version, root directory, disk usage, and active permission mode.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        },
        {
            "name": "log_tail",
            "description": "Read the last N lines (default 50, max 500) of a confined file or shortcut (fik, tunnel, server).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": 'Shortcut ("fik", "tunnel", "server") or relative file path'},
                    "lines": {"type": "number", "description": "Number of trailing lines (default 50, max 500)"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "proc_list",
            "description": "List running processes owned by the current host user (ps -u).",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        },
        {
            "name": "cron_list",
            "description": "List crontab entries for the current host user (crontab -l).",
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
            "name": "fs_search",
            "description": "Search filenames and optional text content inside the confined host root.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Substring to match against names or file contents"},
                    "path": {"type": "string", "description": 'Relative directory to search (defaults to ".")'},
                    "content": {"type": "boolean", "description": "Also search inside text files (default false)"},
                    "maxResults": {"type": "number", "description": "Max matches to return (default 50, max 200)"},
                },
                "required": ["query"],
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
                "description": "Create or overwrite a UTF-8 file inside the confined host root (creates missing parent directories automatically).",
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
                "name": "fs_patch",
                "description": "Apply an exact find-and-replace edit in a confined UTF-8 file.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": "Relative file path from host root"},
                        "search": {"type": "string", "description": "Exact text to find"},
                        "replace": {"type": "string", "description": "Replacement text"},
                        "replaceAll": {"type": "boolean", "description": "Replace every match instead of requiring a unique match"},
                    },
                    "required": ["path", "search", "replace"],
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
    return {
        "hostname": platform.node(),
        "platform": sys.platform,
        "arch": platform.machine(),
        "release": platform.release(),
        "runtime": f"python {platform.python_version()}",
        "home": config["home"],
        "hostRootWritable": is_host_root_writable(config),
        "effectiveUser": get_effective_user(config),
        "mode": current_mode_label(config),
        "disk": disk,
    }


def run_fs_list(config: dict[str, Any], rel_path: str = ".") -> dict[str, Any]:
    if get_drop_ids_if_needed(config):
        return run_fs_op_as_dropped(config, "fs_list", {"path": rel_path})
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
    if get_drop_ids_if_needed(config):
        return run_fs_op_as_dropped(config, "fs_read", {"path": rel_path})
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
    if get_drop_ids_if_needed(config):
        return run_fs_op_as_dropped(config, "fs_write", {"path": rel_path, "content": content})
    real_root, target = resolve_confined_path(config["home"], rel_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(encoded)
    return {
        "ok": True,
        "path": os.path.relpath(str(target), str(real_root)),
        "bytesWritten": len(encoded),
    }


def run_fs_search(config: dict[str, Any], query: Any, rel_path: str = ".", search_content: bool = False, max_results: Any = 50) -> dict[str, Any]:
    if not isinstance(query, str) or not query.strip():
        raise ValueError('Missing required "query" string.')
    if get_drop_ids_if_needed(config):
        return run_fs_op_as_dropped(config, "fs_search", {
            "query": query,
            "path": rel_path or ".",
            "searchContent": bool(search_content),
            "maxResults": max_results,
        })
    needle = query.lower()
    try:
        limit = min(max(int(max_results), 1), 200)
    except (TypeError, ValueError):
        limit = 50
    real_root, target = resolve_confined_path(config["home"], rel_path or ".")
    if not target.is_dir():
        raise ValueError("Search target path is not a directory.")

    matches: list[dict[str, Any]] = []
    scanned = 0
    truncated = False
    stack = [target]
    while stack and len(matches) < limit and scanned < MAX_SEARCH_FILES:
        current = stack.pop()
        try:
            entries = sorted(current.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for entry in entries:
            if len(matches) >= limit or scanned >= MAX_SEARCH_FILES:
                truncated = True
                break
            if entry.is_symlink():
                continue
            if entry.is_dir():
                if entry.name not in SKIP_SEARCH_DIRS:
                    stack.append(entry)
                continue
            if not entry.is_file():
                continue
            scanned += 1
            rel = os.path.relpath(str(entry), str(real_root))
            name_hit = needle in entry.name.lower()
            content_hit: dict[str, Any] | None = None
            if search_content:
                try:
                    if entry.stat().st_size <= MAX_READ_BYTES:
                        raw = entry.read_bytes()
                        if b"\x00" not in raw[:1024]:
                            lines = raw.decode("utf-8", errors="replace").splitlines()
                            for idx, line in enumerate(lines, start=1):
                                if needle in line.lower():
                                    content_hit = {"line": idx, "snippet": line[:200]}
                                    break
                except OSError:
                    pass
            if name_hit or content_hit:
                item: dict[str, Any] = {
                    "path": rel,
                    "matchType": "both" if (name_hit and content_hit) else ("name" if name_hit else "content"),
                }
                if content_hit:
                    item.update(content_hit)
                matches.append(item)
    if stack and scanned >= MAX_SEARCH_FILES:
        truncated = True
    return {
        "query": query,
        "path": os.path.relpath(str(target), str(real_root)) or ".",
        "contentSearch": bool(search_content),
        "matches": matches,
        "scanned": scanned,
        "truncated": truncated,
    }


def run_fs_patch(config: dict[str, Any], rel_path: Any, search: Any, replace: Any, replace_all: bool = False) -> dict[str, Any]:
    if config["readOnly"]:
        raise ValueError("Server is running in --read-only mode.")
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise ValueError('Missing required "path" string.')
    if not isinstance(search, str) or not search:
        raise ValueError('Missing required non-empty "search" string.')
    if not isinstance(replace, str):
        raise ValueError('Missing required "replace" string.')
    if get_drop_ids_if_needed(config):
        return run_fs_op_as_dropped(config, "fs_patch", {
            "path": rel_path,
            "search": search,
            "replace": replace,
            "replaceAll": bool(replace_all),
        })
    real_root, target = resolve_confined_path(config["home"], rel_path)
    if not target.is_file():
        raise ValueError("Target path is not a regular file.")
    if target.stat().st_size > MAX_BODY_BYTES:
        raise ValueError("File exceeds 1 MB patch limit.")
    original = target.read_text(encoding="utf-8")
    count = original.count(search)
    if count == 0:
        raise ValueError("Search text was not found in target file.")
    if count > 1 and not replace_all:
        raise ValueError(f"Search text matched {count} times. Provide more context or pass replaceAll: true.")
    updated = original.replace(search, replace) if replace_all else original.replace(search, replace, 1)
    encoded = updated.encode("utf-8")
    if len(encoded) > MAX_BODY_BYTES:
        raise ValueError("Patched file exceeds 1 MB size limit.")
    target.write_bytes(encoded)
    return {
        "ok": True,
        "path": os.path.relpath(str(target), str(real_root)),
        "replacements": count if replace_all else 1,
    }


def run_log_tail(config: dict[str, Any], source_path: Any = "tunnel", lines: Any = 50) -> dict[str, Any]:
    try:
        count = min(max(int(lines), 1), 500)
    except (TypeError, ValueError):
        count = 50
    shortcuts = {
        "fik": LOG_FILE,
        "tunnel": TUNNEL_LOG_FILE,
        "server": SERVER_LOG_FILE,
    }
    key = source_path.strip() if isinstance(source_path, str) and source_path.strip() else "tunnel"
    if key in shortcuts:
        if get_drop_ids_if_needed(config):
            raise ValueError('Internal fik log shortcuts (fik, server, tunnel) are blocked when running as root with noRoot enabled because ~/.fik is owned by root. Run "fik logs <name>" on the host terminal, pass a log file path inside the host root, or start with --allow-root if you explicitly trust the agent.')
        target = shortcuts[key]
        label = key
        if not target.exists():
            return {"source": label, "lines": count, "exists": False, "content": ""}
    else:
        if get_drop_ids_if_needed(config):
            return run_fs_op_as_dropped(config, "log_tail", {"path": key, "lines": count})
        real_root, target = resolve_confined_path(config["home"], key)
        label = os.path.relpath(str(target), str(real_root))
        if not target.is_file():
            raise ValueError("Target path is not a regular file.")
    size = target.stat().st_size
    start = max(0, size - 256 * 1024)
    with open(target, "rb") as fh:
        fh.seek(start)
        chunk = fh.read()
    all_lines = chunk.decode("utf-8", errors="replace").splitlines()
    return {
        "source": label,
        "lines": count,
        "exists": True,
        "content": "\n".join(all_lines[-count:]),
    }


def run_proc_list(config: dict[str, Any] | None = None) -> dict[str, Any]:
    drop = get_drop_ids_if_needed(config) if config else None
    user = str(drop["user"]) if drop else ""
    if not drop:
        try:
            user = os.environ.get("USER") or ""
            if not user and hasattr(os, "getuid"):
                import pwd
                user = pwd.getpwuid(os.getuid()).pw_name
        except Exception:
            user = str(os.getuid()) if hasattr(os, "getuid") else ""
    argv = ["ps", "-u", user, "-o", "pid=,pcpu=,pmem=,args="] if user else ["ps", "-o", "pid=,pcpu=,pmem=,args="]
    kwargs = drop_subprocess_kwargs(drop)
    env = build_safe_child_env(config, drop) if config else None
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=5, shell=False, env=env, **kwargs)
    processes = []
    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if len(processes) >= 200:
            break
        m = re.match(r"^(\d+)\s+(\S+)\s+(\S+)\s+(.*)$", line)
        if m:
            processes.append({"pid": int(m.group(1)), "cpu": m.group(2), "mem": m.group(3), "command": m.group(4)[:300]})
        else:
            processes.append({"pid": None, "cpu": "", "mem": "", "command": line[:300]})
    out: dict[str, Any] = {"user": user or "current", "count": len(processes), "processes": processes}
    if drop:
        out["note"] = (
            f'Filtered to effective user "{user}" because Fik is running as root with noRoot enabled. '
            "Pass --allow-root to inspect all host processes."
        )
    return out


def run_cron_list(config: dict[str, Any] | None = None) -> dict[str, Any]:
    drop = get_drop_ids_if_needed(config) if config else None
    kwargs = drop_subprocess_kwargs(drop)
    env = build_safe_child_env(config, drop) if config else None
    try:
        proc = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=5, shell=False, env=env, **kwargs)
    except FileNotFoundError:
        return {"entries": [], "note": "crontab command is not available on this host."}
    if proc.returncode != 0:
        if re.search(r"no crontab", proc.stderr or "", re.IGNORECASE):
            return {"entries": [], "note": "No crontab configured for this user."}
        raise RuntimeError((proc.stderr or "crontab failed").strip())
    entries = [line.rstrip() for line in proc.stdout.splitlines() if line.strip()]
    return {"entries": entries, "note": None}


def run_fs_delete(config: dict[str, Any], rel_path: Any, recursive: bool = False) -> dict[str, Any]:
    if config["readOnly"]:
        raise ValueError("Server is running in --read-only mode.")
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise ValueError('Missing required "path" string.')
    if get_drop_ids_if_needed(config):
        return run_fs_op_as_dropped(config, "fs_delete", {"path": rel_path, "recursive": bool(recursive)})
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
    drop = get_drop_ids_if_needed(config)
    kwargs = drop_subprocess_kwargs(drop)
    try:
        proc = subprocess.run(
            argv,
            cwd=config["home"],
            env=build_safe_child_env(config, drop),
            capture_output=True,
            text=True,
            timeout=20,
            shell=False,
            **kwargs,
        )
    except FileNotFoundError:
        raise ValueError('cPanel UAPI ("uapi") is not available on this host (not a cPanel environment or "uapi" is not in PATH).')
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
    policy_err = check_shell_policy(config, command)
    if policy_err:
        raise ValueError(policy_err)
    _, cwd = resolve_confined_path(config["home"], rel_cwd or ".")
    try:
        clamped_ms = min(max(int(timeout_ms), 1000), 60000)
    except (TypeError, ValueError):
        clamped_ms = 30000
    drop = get_drop_ids_if_needed(config)
    env = build_safe_child_env(config, drop)
    kwargs = drop_subprocess_kwargs(drop)
    try:
        proc = subprocess.run(
            ["/bin/sh", "-c", command],
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=clamped_ms / 1000.0,
            shell=False,
            **kwargs,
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
    if name == "log_tail":
        return run_log_tail(config, args.get("path", "tunnel"), args.get("lines", 50))
    if name == "proc_list":
        return run_proc_list(config)
    if name == "cron_list":
        return run_cron_list(config)
    if name == "fs_list":
        return run_fs_list(config, args.get("path", "."))
    if name == "fs_search":
        return run_fs_search(config, args.get("query"), args.get("path", "."), bool(args.get("content", False)), args.get("maxResults", 50))
    if name == "fs_read":
        return run_fs_read(config, args.get("path"))
    if name == "fs_write":
        return run_fs_write(config, args.get("path"), args.get("content"))
    if name == "fs_patch":
        return run_fs_patch(config, args.get("path"), args.get("search"), args.get("replace"), bool(args.get("replaceAll", False)))
    if name == "fs_delete":
        return run_fs_delete(config, args.get("path"), bool(args.get("recursive", False)))
    if name == "cpanel_uapi":
        return run_cpanel_uapi(config, args.get("module"), args.get("func"), args.get("args"))
    if name == "shell_exec":
        return run_shell_exec(config, args.get("command"), args.get("cwd", "."), args.get("timeoutMs", 30000))
    raise ValueError(f"Unknown tool: {name}")


SUPPORTED_MCP_VERSIONS = ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"]


def handle_mcp_rpc(config: dict[str, Any], payload: Any) -> dict[str, Any] | None:
    if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request."}}
    req_id = payload.get("id")
    method = payload.get("method")
    params = payload.get("params") if isinstance(payload.get("params"), dict) else {}
    try:
        if method == "server/discover":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "resultType": "complete",
                    "supportedVersions": SUPPORTED_MCP_VERSIONS,
                    "capabilities": {"tools": {}},
                    "_meta": {
                        "io.modelcontextprotocol/serverInfo": {"name": "fik-host", "version": VERSION},
                    },
                    "ttlMs": 3600000,
                    "cacheScope": "private",
                },
            }
        if method == "initialize":
            req_ver = params.get("protocolVersion") if isinstance(params.get("protocolVersion"), str) else ""
            negotiated = req_ver if req_ver in SUPPORTED_MCP_VERSIONS else "2025-03-26"
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": negotiated,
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


def summarize_command_detail(tool_or_path: str, args: Any) -> str:
    if not isinstance(args, dict):
        return ""
    if tool_or_path in ("shell_exec", "/api/v1/shell/exec"):
        cmd = args.get("command")
        return re.sub(r"[\r\n]+", " ", cmd)[:240] if isinstance(cmd, str) else ""
    if tool_or_path in ("fs_write", "fs_read", "fs_patch", "fs_delete", "fs_list", "log_tail", "/api/v1/logs/tail") or tool_or_path.startswith("/api/v1/fs/"):
        q = f'query="{args["query"]}" ' if isinstance(args.get("query"), str) else ""
        p = args["path"] if isinstance(args.get("path"), str) else ""
        return (q + p).strip()[:200]
    if tool_or_path in ("cpanel_uapi", "/api/v1/cpanel/uapi"):
        m = args["module"] if isinstance(args.get("module"), str) else ""
        f = args["func"] if isinstance(args.get("func"), str) else ""
        return f"{m}.{f}" if (m or f) else ""
    return ""


def render_web_ui_html() -> str:
    return r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>fik Control Panel</title>
<style>
  *,*::before,*::after{box-sizing:border-box}
  html{-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale}
  body{margin:0;font-family:ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f8fafc;color:#0f172a;font-size:13px;line-height:1.5}
  .hidden{display:none!important}
  .mono{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace}
  .num{font-variant-numeric:tabular-nums}

  /* Buttons & Inputs */
  button{appearance:none;display:inline-flex;align-items:center;justify-content:center;gap:6px;padding:7px 14px;border-radius:6px;border:1px solid #cbd5e1;background:#fff;color:#0f172a;font-family:inherit;font-size:12px;font-weight:500;line-height:1.25;cursor:pointer;white-space:nowrap;flex-shrink:0;transition:background-color .12s ease,border-color .12s ease,color .12s ease}
  button:hover:not(:disabled){background:#f8fafc;border-color:#94a3b8}
  button:focus-visible,input:focus-visible{outline:2px solid #0f172a;outline-offset:2px}
  button.primary{background:#0f172a;color:#fff;border-color:#0f172a}
  button.primary:hover:not(:disabled){background:#1e293b;border-color:#1e293b}
  button:disabled{opacity:.45;cursor:not-allowed}
  input[type=password],input[type=text]{width:100%;height:38px;padding:0 12px;border:1px solid #cbd5e1;border-radius:6px;font-family:inherit;font-size:13px;background:#fff;color:#0f172a;transition:border-color .12s ease}
  input[type=password]::placeholder,input[type=text]::placeholder{color:#94a3b8}
  input[type=password]:hover,input[type=text]:hover{border-color:#94a3b8}

  /* Feedback messages */
  .msg{font-size:12px;line-height:1.4;margin-top:10px;min-height:17px;color:#047857}
  .msg:empty{margin-top:0;min-height:0}
  .msg.err{color:#991b1b}

  /* Login screen */
  .login-shell{min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:32px 16px}
  .login-brand{display:flex;align-items:baseline;gap:8px;margin-bottom:18px;font-size:14px}
  .login-brand strong{font-size:17px;font-weight:700;letter-spacing:-0.03em;color:#0f172a}
  .login-brand .sep{color:#cbd5e1}
  .login-brand span{color:#64748b;font-weight:500}
  .login-panel{width:100%;max-width:400px;background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:28px}
  .login-panel h1{margin:0;font-size:18px;font-weight:600;letter-spacing:-0.02em;color:#0f172a}
  .login-panel .lead{margin:6px 0 0;font-size:13px;color:#64748b;line-height:1.5}
  .login-form{margin-top:20px}
  .login-foot{max-width:400px;margin:16px 0 0;text-align:center;font-size:12px;color:#64748b;line-height:1.5}

  /* Form fields */
  .field{margin-bottom:12px}
  .field-label{display:flex;align-items:baseline;justify-content:space-between;gap:8px;margin-bottom:5px}
  .field-label label{font-size:12px;font-weight:500;color:#334155}
  .field-hint{font-size:11px;color:#64748b}
  .pw-divider{border-top:1px solid #e2e8f0;margin:14px 0 12px}

  /* App shell & top bar */
  .topbar{background:#fff;border-bottom:1px solid #e2e8f0}
  .topbar-inner{max-width:1120px;margin:0 auto;padding:14px 24px;display:flex;align-items:center;justify-content:space-between;gap:16px}
  .identity{min-width:0}
  .identity h1{margin:0;font-size:16px;font-weight:600;letter-spacing:-0.02em;color:#0f172a;line-height:1.3}
  .meta-line{margin-top:3px;font-size:12px;color:#64748b;line-height:1.5;display:flex;flex-wrap:wrap;gap:0 6px}
  .meta-item{white-space:nowrap;max-width:100%;overflow:hidden;text-overflow:ellipsis}
  .meta-sep{color:#cbd5e1;user-select:none}
  .topbar-actions{display:flex;align-items:center;gap:8px;flex-shrink:0}
  .workspace{max-width:1120px;margin:0 auto;padding:24px}

  /* Notice banner (flat hairline, no thick left bar) */
  .notice{background:#fffbeb;border:1px solid #fde68a;color:#92400e;border-radius:6px;padding:11px 14px;font-size:12px;line-height:1.45;margin-bottom:20px}
  .notice strong{font-weight:600;color:#78350f}

  /* Panels */
  .panel{background:#fff;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden}
  .panel-head{padding:16px 20px;border-bottom:1px solid #e2e8f0}
  .panel-head h2{margin:0;font-size:14px;font-weight:600;letter-spacing:-0.01em;color:#0f172a;line-height:1.35}
  .panel-head p{margin:3px 0 0;font-size:12px;color:#64748b;line-height:1.45}
  .panel-body{padding:18px 20px}
  .panel-foot{padding:10px 20px;border-top:1px solid #f1f5f9;background:#fcfcfd;font-size:12px;color:#047857;min-height:38px;display:flex;align-items:center}
  .panel-foot.err{color:#991b1b}
  .panel-foot.empty{color:#64748b}

  /* Two-column layout */
  .grid{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(0,1fr);gap:20px;align-items:stretch}
  #perm-card{display:flex;flex-direction:column}
  #perm-card .perm-list{flex:1 1 auto}

  /* Locked state (forced password change centers cleanly) */
  #app-view.is-locked .notice{max-width:460px;margin:20px auto 16px}
  #app-view.is-locked .grid{display:block;max-width:460px;margin:0 auto}
  #app-view.is-locked #pw-section{border-top:0}

  /* Permission rows with accessible CSS switches */
  .perm-list{margin:0;display:flex;flex-direction:column}
  .perm-row{flex:1 1 auto;display:flex;align-items:center;justify-content:space-between;gap:20px;padding:16px 20px;border-bottom:1px solid #f1f5f9;cursor:pointer;transition:background-color .1s ease}
  .perm-row:last-child{border-bottom:0}
  .perm-row:hover{background:#f8fafc}
  .perm-copy{min-width:0}
  .perm-title{display:block;font-size:13px;font-weight:500;color:#0f172a;line-height:1.35}
  .perm-desc{display:block;font-size:12px;color:#64748b;margin-top:2px;line-height:1.4}
  .switch-wrap{display:flex;align-items:center;gap:10px;flex-shrink:0}
  .switch-state{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:11px;font-weight:500;color:#64748b;min-width:24px;text-align:right}
  .perm-row:has(input:checked) .switch-state{color:#0f172a}
  input.switch{appearance:none;-webkit-appearance:none;position:relative;width:36px;height:20px;margin:0;border-radius:999px;background:#cbd5e1;border:1px solid transparent;cursor:pointer;flex-shrink:0;transition:background-color .14s ease}
  input.switch::after{content:"";position:absolute;top:2px;left:2px;width:14px;height:14px;border-radius:50%;background:#fff;transition:transform .14s ease}
  input.switch:checked{background:#0f172a}
  input.switch:checked::after{transform:translateX(16px)}
  input.switch:focus-visible{outline:2px solid #0f172a;outline-offset:2px}

  /* Keepalive segmented control */
  .section-block{padding:16px 20px}
  .section-block + .section-block{border-top:1px solid #e2e8f0}
  .section-block h2{margin:0;font-size:14px;font-weight:600;letter-spacing:-0.01em;color:#0f172a;line-height:1.35}
  .section-block .sub{margin:3px 0 0;font-size:12px;color:#64748b;line-height:1.45}
  .segmented{display:inline-flex;flex-wrap:wrap;gap:2px;padding:3px;margin-top:12px;background:#f1f5f9;border:1px solid #e2e8f0;border-radius:7px}
  .segmented button{border:1px solid transparent;background:transparent;color:#475569;padding:6px 11px;font-size:12px;font-weight:500;border-radius:5px}
  .segmented button:hover:not(:disabled):not(.active){background:#e2e8f0;border-color:transparent;color:#0f172a}
  .segmented button.active{background:#fff;color:#0f172a;border-color:#cbd5e1}
  .segmented button:disabled{opacity:.45;cursor:not-allowed}
  .ka-meta{margin-top:12px;font-size:12px;color:#64748b;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;line-height:1.5;overflow-wrap:anywhere}

  /* Logs section */
  .logs-panel{margin-top:20px}
  .logs-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;padding:16px 20px;border-bottom:1px solid #e2e8f0}
  .logs-title-row{display:flex;flex-wrap:wrap;align-items:baseline;gap:10px}
  .logs-title-row h2{margin:0;font-size:14px;font-weight:600;letter-spacing:-0.01em;color:#0f172a}
  .log-count{font-size:12px;color:#64748b;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-variant-numeric:tabular-nums}
  .logs-head p{margin:3px 0 0;font-size:12px;color:#64748b}
  .logs-tools{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
  .logs-tools input[type=text]{width:200px;height:32px;padding:0 10px;font-size:12px}
  .segmented.compact{margin-top:0;padding:2px}
  .segmented.compact button{padding:4px 10px;font-size:12px}
  .logs-bar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;padding:9px 20px;border-bottom:1px solid #e2e8f0;background:#fcfcfd}
  .logs-hint{font-size:12px;color:#64748b}
  .logs-actions{display:flex;flex-wrap:wrap;align-items:center;gap:6px}
  .logs-actions button{padding:5px 10px;font-size:12px}
  .logs-msg{font-size:12px;color:#047857}
  .logs-msg.err{color:#991b1b}
  .confirm-group{display:inline-flex;align-items:center;gap:6px}
  button.danger{color:#991b1b;border-color:#fecaca;background:#fff}
  button.danger:hover:not(:disabled){background:#fef2f2;border-color:#f87171}
  button.danger-solid{background:#991b1b;color:#fff;border-color:#991b1b}
  button.danger-solid:hover:not(:disabled){background:#7f1d1d;border-color:#7f1d1d}
  .auto-toggle{display:inline-flex;align-items:center;gap:6px;font-size:12px;color:#475569;padding:0 6px;cursor:pointer;user-select:none;white-space:nowrap}
  .auto-toggle input{margin:0;accent-color:#0f172a;cursor:pointer}
  .table-wrap{overflow-x:auto}
  table{width:100%;min-width:720px;border-collapse:collapse;font-size:12px}
  th{text-align:left;padding:9px 16px;background:#f8fafc;border-bottom:1px solid #e2e8f0;color:#64748b;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;white-space:nowrap}
  td{padding:10px 16px;border-bottom:1px solid #f1f5f9;vertical-align:top;color:#334155;line-height:1.45}
  tbody tr:last-child td{border-bottom:0}
  tbody tr.log-row{cursor:pointer}
  tbody tr.log-row:hover td{background:#f8fafc}
  tbody tr.log-row:focus-visible{outline:2px solid #0f172a;outline-offset:-2px}
  tbody tr.blocked td{background:#fef8f8}
  tbody tr.blocked:hover td{background:#fdf2f2}
  tbody tr.expanded td{background:#f8fafc;border-bottom-color:#e2e8f0}
  tbody tr.blocked.expanded td{background:#fdf2f2;border-bottom-color:#fecaca}
  tbody tr.detail-row td{background:#f8fafc;padding:12px 20px;border-bottom:1px solid #e2e8f0;cursor:default}
  tbody tr.detail-row:hover td{background:#f8fafc}
  .detail-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px 18px}
  .detail-item{min-width:0}
  .detail-wide{grid-column:1 / -1}
  .detail-label{display:block;font-size:11px;font-weight:600;color:#64748b;margin-bottom:2px}
  .detail-val{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:12px;color:#0f172a;white-space:pre-wrap;word-break:break-word;display:block}
  .detail-val.err{color:#991b1b}
  th.r,td.r{text-align:right}
  td.time{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-variant-numeric:tabular-nums;color:#475569;white-space:nowrap}
  td.action{font-weight:500;color:#0f172a;white-space:nowrap}
  td.cmd{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;word-break:break-word;color:#0f172a;max-width:440px}
  .cmd-err{display:block;margin-top:2px;font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;font-size:11px;color:#991b1b}
  td.status{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-variant-numeric:tabular-nums;white-space:nowrap;font-weight:500}
  td.status-ok{color:#047857}
  td.status-err{color:#991b1b;font-weight:600}
  td.dur{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-variant-numeric:tabular-nums;color:#64748b;white-space:nowrap}
  td.ip{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-variant-numeric:tabular-nums;color:#64748b;white-space:nowrap}
  td.empty-cell{padding:36px 20px;text-align:center;color:#64748b}
  .empty-title{display:block;font-size:13px;font-weight:500;color:#334155;margin-bottom:3px}
  .empty-sub{display:block;font-size:12px;color:#64748b}
  .empty-btn{margin-top:10px}
  .stopped-panel{max-width:480px;margin:40px auto;background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:28px;text-align:center}
  .stopped-panel h2{margin:0;font-size:17px;font-weight:600;color:#0f172a}
  .stopped-panel p{margin:8px 0 0;font-size:13px;color:#64748b;line-height:1.5}

  @media (prefers-reduced-motion:reduce){*{transition:none!important}}
  @media (max-width:860px){
    .grid{grid-template-columns:1fr}
    .topbar-inner{padding:14px 16px;flex-wrap:wrap}
    .topbar-actions{flex-wrap:wrap}
    .workspace{padding:16px}
    .logs-tools{width:100%}
    .logs-tools input[type=text]{flex:1 1 160px;width:auto}
  }
</style>
</head>
<body>
<div id="login-view" class="login-shell">
  <div class="login-brand">
    <strong>fik</strong><span class="sep">&middot;</span><span>Control Panel</span>
  </div>
  <div class="login-panel">
    <h1>Sign in</h1>
    <p class="lead">Enter the 6-digit startup code printed in your terminal or your custom password.</p>
    <form id="login-form" class="login-form">
      <div class="field">
        <div class="field-label">
          <label for="login-pass">Password</label>
        </div>
        <input id="login-pass" type="password" autocomplete="current-password" placeholder="Startup code or password" required />
      </div>
      <button class="primary" type="submit" style="width:100%;height:38px">Unlock</button>
      <div id="login-msg" class="msg err" role="alert"></div>
    </form>
  </div>
  <p class="login-foot">Startup codes expire 5 minutes after launch. Repeated failed attempts trigger a temporary lockout.</p>
</div>

<div id="app-view" class="hidden">
  <header class="topbar">
    <div class="topbar-inner">
      <div class="identity">
        <h1 id="title">fik</h1>
        <div id="meta" class="meta-line mono num"></div>
      </div>
      <div class="topbar-actions">
        <button id="refresh-all" type="button">Refresh</button>
        <span id="stop-wrap" class="confirm-group hidden">
          <button id="stop-btn" class="danger" type="button">Stop session</button>
          <button id="stop-confirm" class="danger-solid hidden" type="button">Confirm stop</button>
          <button id="stop-cancel" class="hidden" type="button">Cancel</button>
        </span>
        <button id="logout-btn" type="button">Sign out</button>
      </div>
    </div>
  </header>

  <main class="workspace">
    <div id="stopped-banner" class="stopped-panel hidden" role="status">
      <h2>Session stopped</h2>
      <p>The server, tunnel, and keepalive worker have been shut down. Run <span class="mono">start fik</span> in your terminal to open a new tunnel and startup code.</p>
    </div>

    <div id="pw-warn" class="notice hidden" role="status">
      <strong>Startup code accepted.</strong> Create your admin account to unlock permissions, keepalive controls, and request logs.
    </div>

    <div class="grid">
      <section id="perm-card" class="panel" aria-labelledby="perm-heading">
        <div class="panel-head">
          <h2 id="perm-heading">Agent permissions</h2>
          <p>Enforced immediately on incoming MCP and REST API requests.</p>
        </div>
        <div class="perm-list">
          <label class="perm-row" for="perm-readOnly">
            <span class="perm-copy">
              <span class="perm-title">Read-only</span>
              <span class="perm-desc">Block file edits, deletes, cPanel mutations, and shell execution</span>
            </span>
            <span class="switch-wrap">
              <span class="switch-state" id="state-readOnly">Off</span>
              <input id="perm-readOnly" class="switch" type="checkbox" role="switch" />
            </span>
          </label>
          <label class="perm-row" for="perm-noShell">
            <span class="perm-copy">
              <span class="perm-title">No shell</span>
              <span class="perm-desc">Disable shell_exec completely while keeping scoped file tools</span>
            </span>
            <span class="switch-wrap">
              <span class="switch-state" id="state-noShell">Off</span>
              <input id="perm-noShell" class="switch" type="checkbox" role="switch" />
            </span>
          </label>
          <label class="perm-row" for="perm-noSudo">
            <span class="perm-copy">
              <span class="perm-title">No sudo</span>
              <span class="perm-desc">Block sudo, su, doas, pkexec, and visudo in shell commands</span>
            </span>
            <span class="switch-wrap">
              <span class="switch-state" id="state-noSudo">Off</span>
              <input id="perm-noSudo" class="switch" type="checkbox" role="switch" />
            </span>
          </label>
          <label class="perm-row" for="perm-noRoot">
            <span class="perm-copy">
              <span class="perm-title">No root</span>
              <span class="perm-desc">Drop OS privileges to nobody when running as root and block system paths</span>
            </span>
            <span class="switch-wrap">
              <span class="switch-state" id="state-noRoot">Off</span>
              <input id="perm-noRoot" class="switch" type="checkbox" role="switch" />
            </span>
          </label>
        </div>
        <div id="perm-msg" class="panel-foot empty" role="status">Changes apply to subsequent requests.</div>
      </section>

      <div class="panel">
        <section id="ka-section" class="section-block" aria-labelledby="ka-heading">
          <h2 id="ka-heading">Keepalive &amp; background</h2>
          <p class="sub">Keeps the session alive up to the maximum lifetime cap.</p>
          <div id="ka-buttons" class="segmented" role="group" aria-label="Keepalive mode">
            <button type="button" data-ka="off">Off</button>
            <button type="button" data-ka="ping">Ping 60s</button>
            <button type="button" data-ka="tmux">tmux</button>
            <button type="button" data-ka="screen">screen</button>
            <button type="button" data-ka="nohup">nohup</button>
          </div>
          <div id="ka-status" class="ka-meta num"></div>
          <div id="ka-msg" class="msg" role="status"></div>
        </section>

        <section id="pw-section" class="section-block" aria-labelledby="pw-heading">
          <h2 id="pw-heading">Change password</h2>
          <p id="pw-sub" class="sub">Stored as a salted SHA-256 hash in memory only.</p>
          <form id="pw-form" style="margin-top:14px">
            <div id="pw-name-field" class="field hidden">
              <div class="field-label">
                <label for="pw-name">1. Name</label>
                <span class="field-hint">Display only (not needed on login)</span>
              </div>
              <input id="pw-name" type="text" maxlength="48" autocomplete="name" placeholder="e.g. Andi" />
            </div>
            <div id="pw-cur-field" class="field">
              <div class="field-label">
                <label id="pw-cur-label" for="pw-cur">Current password</label>
                <span id="pw-cur-hint" class="field-hint">Verify identity</span>
              </div>
              <input id="pw-cur" type="password" autocomplete="current-password" placeholder="Enter current password" />
            </div>
            <div id="pw-divider" class="pw-divider" aria-hidden="true"></div>
            <div class="field">
              <div class="field-label">
                <label id="pw-new-label" for="pw-new">New password</label>
                <span class="field-hint">Minimum 6 characters</span>
              </div>
              <input id="pw-new" type="password" autocomplete="new-password" minlength="6" placeholder="Choose a new password" required />
            </div>
            <div class="field">
              <div class="field-label">
                <label id="pw-confirm-label" for="pw-confirm">Confirm new password</label>
              </div>
              <input id="pw-confirm" type="password" autocomplete="new-password" minlength="6" placeholder="Re-enter new password" required />
            </div>
            <button id="pw-submit" class="primary" type="submit">Update password</button>
            <div id="pw-msg" class="msg" role="status"></div>
          </form>
        </section>
      </div>
    </div>

    <section id="logs-card" class="panel logs-panel" aria-labelledby="logs-heading">
      <div class="logs-head">
        <div>
          <div class="logs-title-row">
            <h2 id="logs-heading">Request &amp; command log</h2>
            <span id="log-count" class="log-count"></span>
          </div>
          <p>UTC timestamp, action, command or path sent by the agent, HTTP status, duration, and client IP. <span id="log-updated" class="num"></span></p>
        </div>
        <div class="logs-tools">
          <div id="log-status-filter" class="segmented compact" role="group" aria-label="Filter by status">
            <button type="button" data-status="all" class="active" aria-pressed="true">All</button>
            <button type="button" data-status="blocked" aria-pressed="false">Blocked</button>
            <button type="button" data-status="ok" aria-pressed="false">OK</button>
          </div>
          <input id="log-filter" type="text" placeholder="Filter action, command, IP..." aria-label="Filter logs" />
          <label class="auto-toggle" for="auto-refresh"><input id="auto-refresh" type="checkbox" checked />Auto-refresh</label>
          <button id="logs-refresh" type="button">Reload</button>
        </div>
      </div>
      <div class="logs-bar">
        <span class="logs-hint">Click any row to inspect full details.</span>
        <div class="logs-actions">
          <span id="logs-msg" class="logs-msg" role="status"></span>
          <button id="export-csv" type="button">Export CSV</button>
          <button id="export-json" type="button">Export JSON</button>
          <span id="clear-wrap" class="confirm-group">
            <button id="clear-btn" class="danger" type="button">Clear logs</button>
            <button id="clear-confirm" class="danger-solid hidden" type="button">Confirm clear</button>
            <button id="clear-cancel" class="hidden" type="button">Cancel</button>
          </span>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Timestamp (UTC)</th>
              <th>Action</th>
              <th>Command / path</th>
              <th class="r">Status</th>
              <th class="r">Duration</th>
              <th>Client IP</th>
            </tr>
          </thead>
          <tbody id="logs-body">
            <tr><td colspan="6" class="empty-cell"><span class="empty-title">No requests recorded yet</span><span class="empty-sub">Incoming MCP and REST API calls appear here automatically.</span></td></tr>
          </tbody>
        </table>
      </div>
    </section>
  </main>
</div>

<script>
(function(){
  let csrf = '';
  let allLogs = [];
  let statusFilter = 'all';
  let expandedKey = '';
  let confirmState = 'none';
  let isSetupMode = false;
  let stopped = false;
  let timer = null;
  const PERM_KEYS = ['readOnly', 'noShell', 'noSudo', 'noRoot'];
  const $ = (id) => document.getElementById(id);

  function setMsg(id, text, isErr) {
    const el = $(id);
    if (!el) return;
    if (id === 'perm-msg') {
      el.textContent = text || 'Changes apply to subsequent requests.';
      el.className = 'panel-foot' + (text ? (isErr ? ' err' : '') : ' empty');
      return;
    }
    if (id === 'logs-msg') {
      el.textContent = text || '';
      el.className = 'logs-msg' + (isErr ? ' err' : '');
      return;
    }
    el.textContent = text || '';
    el.className = 'msg' + (isErr ? ' err' : '');
  }

  function setConfirmState(next) {
    confirmState = next;
    const isStop = next === 'stop';
    const isClear = next === 'clear';
    $('stop-btn').classList.toggle('hidden', isStop);
    $('stop-confirm').classList.toggle('hidden', !isStop);
    $('stop-cancel').classList.toggle('hidden', !isStop);
    $('clear-btn').classList.toggle('hidden', isClear);
    $('clear-confirm').classList.toggle('hidden', !isClear);
    $('clear-cancel').classList.toggle('hidden', !isClear);
  }

  function syncSwitchLabels() {
    for (const k of PERM_KEYS) {
      const box = $('perm-' + k);
      const lbl = $('state-' + k);
      if (box && lbl) lbl.textContent = box.checked ? 'On' : 'Off';
    }
  }

  function formatUtcTime(raw) {
    if (!raw) return '-';
    const s = String(raw);
    if (s.length >= 19 && s.charAt(10) === 'T') {
      return s.slice(0, 10) + ' ' + s.slice(11, 19);
    }
    return s;
  }

  function entryKey(e) {
    return [e.time || '', e.action || e.method || '', e.command || '', String(e.status || ''), e.ip || '', String(e.durationMs || '')].join('|');
  }

  function getFilteredLogs() {
    const q = $('log-filter').value.trim().toLowerCase();
    return allLogs.filter((e) => {
      const isBad = !!(e.blocked || e.status >= 400);
      if (statusFilter === 'blocked' && !isBad) return false;
      if (statusFilter === 'ok' && isBad) return false;
      if (!q) return true;
      return (e.time + ' ' + e.action + ' ' + e.command + ' ' + e.ip + ' ' + (e.error || '')).toLowerCase().includes(q);
    });
  }

  function csvCell(v) {
    let s = String(v == null ? '' : v);
    const ch = s.charAt(0);
    const code = s.length ? s.charCodeAt(0) : 0;
    if (ch === '=' || ch === '+' || ch === '-' || ch === '@' || code === 9 || code === 13) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => { URL.revokeObjectURL(url); }, 1000);
  }

  async function api(path, opts) {
    const o = Object.assign({ headers: {}, credentials: 'same-origin' }, opts || {});
    if (o.body && typeof o.body === 'object') {
      o.headers['Content-Type'] = 'application/json';
      o.body = JSON.stringify(o.body);
    }
    if (csrf && o.method && o.method !== 'GET') {
      o.headers['X-FIK-CSRF'] = csrf;
    }
    try {
      const r = await fetch(path, o);
      const data = await r.json().catch(() => ({}));
      return { ok: r.ok, status: r.status, data };
    } catch {
      return { ok: false, status: 0, data: { error: 'Network error. Check your tunnel connection and try again.' } };
    }
  }

  function showLogin() {
    stopped = false;
    setConfirmState('none');
    $('login-view').classList.remove('hidden');
    $('app-view').classList.add('hidden');
    $('app-view').classList.remove('is-locked');
    $('stopped-banner').classList.add('hidden');
    if (timer) { clearInterval(timer); timer = null; }
  }

  function showStopped() {
    stopped = true;
    setConfirmState('none');
    if (timer) { clearInterval(timer); timer = null; }
    $('pw-warn').classList.add('hidden');
    $('perm-card').classList.add('hidden');
    $('ka-section').classList.add('hidden');
    $('logs-card').classList.add('hidden');
    $('stop-wrap').classList.add('hidden');
    $('refresh-all').disabled = true;
    const grid = document.querySelector('.grid');
    if (grid) grid.classList.add('hidden');
    $('stopped-banner').classList.remove('hidden');
  }

  function showApp(state) {
    if (stopped) return;
    csrf = state.csrf || csrf;
    const mustChange = !!state.mustChangePassword;
    $('login-view').classList.add('hidden');
    $('app-view').classList.remove('hidden');
    $('app-view').classList.toggle('is-locked', mustChange);
    $('stopped-banner').classList.add('hidden');
    const grid = document.querySelector('.grid');
    if (grid) grid.classList.remove('hidden');
    $('refresh-all').disabled = false;
    $('title').textContent = 'fik v' + state.version + ' · ' + state.mode;
    const metaParts = [];
    if (state.adminName) metaParts.push('Admin: ' + state.adminName);
    metaParts.push('Root: ' + state.home);
    metaParts.push('MCP: ' + (state.mcpUrl || '/mcp'));
    if (state.effectiveUser) metaParts.push('OS user: ' + state.effectiveUser);
    else if (state.privilegesDropped) metaParts.push('OS user: nobody');
    if (state.expiresAt) metaParts.push('Expires: ' + formatUtcTime(state.expiresAt) + ' UTC');
    const metaEl = $('meta');
    metaEl.textContent = '';
    metaParts.forEach((part, idx) => {
      if (idx > 0) {
        const sep = document.createElement('span');
        sep.className = 'meta-sep';
        sep.setAttribute('aria-hidden', 'true');
        sep.textContent = '·';
        metaEl.appendChild(sep);
      }
      const sp = document.createElement('span');
      sp.className = 'meta-item';
      sp.textContent = part;
      metaEl.appendChild(sp);
    });
    isSetupMode = mustChange;
    $('pw-warn').classList.toggle('hidden', !mustChange);
    $('perm-card').classList.toggle('hidden', mustChange);
    $('ka-section').classList.toggle('hidden', mustChange);
    $('logs-card').classList.toggle('hidden', mustChange);
    $('stop-wrap').classList.toggle('hidden', mustChange);
    $('pw-name-field').classList.toggle('hidden', !mustChange);
    $('pw-name').required = mustChange;
    $('pw-cur-field').classList.toggle('hidden', mustChange);
    $('pw-cur').required = !mustChange;
    $('pw-divider').classList.toggle('hidden', mustChange);
    $('pw-heading').textContent = mustChange ? 'Create admin account' : 'Change password';
    $('pw-sub').textContent = mustChange
      ? 'Name is for display only — sign in later using your password.'
      : 'Stored as a salted SHA-256 hash in memory only.';
    $('pw-new-label').textContent = mustChange ? '2. Password' : 'New password';
    $('pw-confirm-label').textContent = mustChange ? '3. Confirm password' : 'Confirm new password';
    $('pw-new').placeholder = mustChange ? 'Choose a password' : 'Choose a new password';
    $('pw-confirm').placeholder = mustChange ? 'Re-enter password' : 'Re-enter new password';
    $('pw-submit').textContent = mustChange ? 'Create account & unlock' : 'Update password';
    for (const k of PERM_KEYS) {
      $('perm-' + k).checked = !!(state.permissions && state.permissions[k]);
    }
    syncSwitchLabels();
    const ka = state.keepalive || {};
    const avail = ka.available || {};
    for (const btn of $('ka-buttons').querySelectorAll('button')) {
      const m = btn.getAttribute('data-ka');
      btn.classList.toggle('active', (ka.mode || 'off') === m);
      btn.setAttribute('aria-pressed', (ka.mode || 'off') === m ? 'true' : 'false');
      if (m === 'tmux' || m === 'screen' || m === 'nohup') {
        btn.disabled = !avail[m];
        btn.title = avail[m] ? 'Available on host' : m + ' is not installed on this host';
      }
    }
    const parts = ['Active: ' + (ka.mode || 'off')];
    if (ka.pid) parts.push('PID ' + ka.pid);
    if (ka.lastPingAt) parts.push('Last ping: ' + formatUtcTime(ka.lastPingAt));
    if (typeof ka.pingCount === 'number' && ka.pingCount > 0) parts.push(ka.pingCount + ' pings');
    if (typeof state.remainingSec === 'number') {
      const mins = Math.max(0, Math.floor(state.remainingSec / 60));
      const h = Math.floor(mins / 60);
      const m = mins % 60;
      parts.push('Time left: ' + (h > 0 ? h + 'h ' + m + 'm' : m + 'm'));
    }
    $('ka-status').textContent = parts.join(' · ');
    if (!mustChange && !timer && $('auto-refresh').checked) {
      timer = setInterval(() => { loadLogs(); }, 3000);
    } else if (mustChange && timer) {
      clearInterval(timer);
      timer = null;
    }
  }

  function addDetailItem(grid, label, value, isWide, isErr) {
    const wrap = document.createElement('div');
    wrap.className = 'detail-item' + (isWide ? ' detail-wide' : '');
    const lbl = document.createElement('span');
    lbl.className = 'detail-label';
    lbl.textContent = label;
    const val = document.createElement('span');
    val.className = 'detail-val' + (isErr ? ' err' : '');
    val.textContent = value;
    wrap.appendChild(lbl);
    wrap.appendChild(val);
    grid.appendChild(wrap);
  }

  function renderLogs() {
    const q = $('log-filter').value.trim();
    const rows = getFilteredLogs();
    const blockedCount = rows.filter((e) => e.blocked || e.status >= 400).length;
    const countEl = $('log-count');
    if (countEl) {
      if (!allLogs.length) {
        countEl.textContent = '';
      } else {
        const label = rows.length === 1 ? '1 entry' : rows.length + ' entries';
        countEl.textContent = blockedCount > 0 ? label + ' · ' + blockedCount + ' blocked' : label;
      }
    }
    $('export-csv').disabled = !rows.length;
    $('export-json').disabled = !rows.length;
    $('clear-btn').disabled = !allLogs.length;
    const tb = $('logs-body');
    tb.textContent = '';
    if (!rows.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 6;
      td.className = 'empty-cell';
      const title = document.createElement('span');
      title.className = 'empty-title';
      const hasFilter = !!(q || statusFilter !== 'all');
      title.textContent = hasFilter ? 'No requests match the active filters' : 'No requests recorded yet';
      const sub = document.createElement('span');
      sub.className = 'empty-sub';
      sub.textContent = hasFilter ? 'Reset filters to see all recorded requests.' : 'Incoming MCP and REST API calls appear here automatically.';
      td.appendChild(title);
      td.appendChild(sub);
      if (hasFilter) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'empty-btn';
        btn.textContent = 'Clear filters';
        btn.addEventListener('click', () => {
          $('log-filter').value = '';
          statusFilter = 'all';
          for (const b of $('log-status-filter').querySelectorAll('button')) {
            const active = b.getAttribute('data-status') === 'all';
            b.classList.toggle('active', active);
            b.setAttribute('aria-pressed', active ? 'true' : 'false');
          }
          renderLogs();
        });
        td.appendChild(btn);
      }
      tr.appendChild(td);
      tb.appendChild(tr);
      return;
    }
    for (const e of rows) {
      const key = entryKey(e);
      const isExpanded = expandedKey === key;
      const isBad = !!(e.blocked || e.status >= 400);
      const tr = document.createElement('tr');
      tr.className = 'log-row' + (isBad ? ' blocked' : '') + (isExpanded ? ' expanded' : '');
      tr.tabIndex = 0;
      tr.setAttribute('aria-expanded', isExpanded ? 'true' : 'false');

      const toggleRow = () => {
        expandedKey = expandedKey === key ? '' : key;
        renderLogs();
      };
      tr.addEventListener('click', toggleRow);
      tr.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          toggleRow();
        }
      });

      const tdTime = document.createElement('td');
      tdTime.className = 'time';
      tdTime.textContent = formatUtcTime(e.time);
      if (e.time) tdTime.title = String(e.time);
      tr.appendChild(tdTime);

      const tdAction = document.createElement('td');
      tdAction.className = 'action';
      tdAction.textContent = e.action || e.method || '-';
      tr.appendChild(tdAction);

      const tdCmd = document.createElement('td');
      tdCmd.className = 'cmd';
      tdCmd.appendChild(document.createTextNode(e.command || '-'));
      if (e.error) {
        const errSpan = document.createElement('span');
        errSpan.className = 'cmd-err';
        errSpan.textContent = e.error;
        tdCmd.appendChild(errSpan);
      }
      tr.appendChild(tdCmd);

      const tdStatus = document.createElement('td');
      tdStatus.className = 'r status ' + (isBad ? 'status-err' : 'status-ok');
      const code = e.status ? String(e.status) : '-';
      tdStatus.textContent = e.blocked ? code + ' Blocked' : code;
      tr.appendChild(tdStatus);

      const tdDur = document.createElement('td');
      tdDur.className = 'r dur';
      tdDur.textContent = e.durationMs !== undefined ? e.durationMs + 'ms' : '-';
      tr.appendChild(tdDur);

      const tdIp = document.createElement('td');
      tdIp.className = 'ip';
      tdIp.textContent = e.ip || '-';
      tr.appendChild(tdIp);

      tb.appendChild(tr);

      if (isExpanded) {
        const dtr = document.createElement('tr');
        dtr.className = 'detail-row';
        const dtd = document.createElement('td');
        dtd.colSpan = 6;
        const grid = document.createElement('div');
        grid.className = 'detail-grid';
        addDetailItem(grid, 'Raw Timestamp (UTC)', e.time || '-', false, false);
        addDetailItem(grid, 'Action / Method', (e.action || e.method || '-') + (e.method && e.action && e.action !== e.method ? ' (' + e.method + ')' : ''), false, false);
        addDetailItem(grid, 'HTTP Status', e.blocked ? code + ' (Blocked)' : code, false, isBad);
        addDetailItem(grid, 'Duration', e.durationMs !== undefined ? e.durationMs + 'ms' : '-', false, false);
        addDetailItem(grid, 'Client IP', e.ip || '-', false, false);
        addDetailItem(grid, 'Mode', e.mode || '-', false, false);
        addDetailItem(grid, 'Host Root', e.hostRoot || '-', false, false);
        addDetailItem(grid, 'Effective User', e.effectiveUser || '-', false, false);
        addDetailItem(grid, 'Command / Path', e.command || '-', true, false);
        if (e.error) {
          addDetailItem(grid, 'Error / Block Reason', e.error, true, true);
        }
        dtd.appendChild(grid);
        dtr.appendChild(dtd);
        tb.appendChild(dtr);
      }
    }
  }

  async function loadState() {
    if (stopped) return false;
    const r = await api('/ui/api/state');
    if (r.status === 401) { showLogin(); return false; }
    if (r.ok && r.data.ok) { showApp(r.data); return true; }
    return false;
  }

  async function loadLogs() {
    if (stopped) return;
    const r = await api('/ui/api/logs?limit=150');
    if (r.status === 401) { showLogin(); return; }
    if (r.ok && Array.isArray(r.data.entries)) {
      allLogs = r.data.entries;
      const now = new Date().toISOString().slice(11, 19);
      const upd = $('log-updated');
      if (upd) upd.textContent = '· Updated ' + now + ' UTC';
      renderLogs();
    }
  }

  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && confirmState !== 'none') {
      setConfirmState('none');
    }
  });

  $('login-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const btn = $('login-form').querySelector('button[type="submit"]');
    if (btn) btn.disabled = true;
    setMsg('login-msg', '', true);
    const r = await api('/ui/api/login', { method: 'POST', body: { password: $('login-pass').value } });
    if (btn) btn.disabled = false;
    if (!r.ok) { setMsg('login-msg', r.data.error || 'Invalid password.', true); return; }
    $('login-pass').value = '';
    csrf = r.data.csrf || '';
    const loaded = await loadState();
    if (!loaded) {
      setMsg('login-msg', 'Signed in, but the session cookie was not saved. Open this HTTPS link directly in a browser tab with cookies enabled.', true);
      return;
    }
    if (!r.data.mustChangePassword) await loadLogs();
  });

  $('logout-btn').addEventListener('click', async () => {
    await api('/ui/api/logout', { method: 'POST' });
    csrf = '';
    showLogin();
  });

  $('stop-btn').addEventListener('click', () => setConfirmState('stop'));
  $('stop-cancel').addEventListener('click', () => setConfirmState('none'));
  $('stop-confirm').addEventListener('click', async () => {
    $('stop-confirm').disabled = true;
    const r = await api('/ui/api/stop', { method: 'POST' });
    $('stop-confirm').disabled = false;
    if (!r.ok) {
      setConfirmState('none');
      setMsg('perm-msg', r.data.error || 'Failed to stop session.', true);
      return;
    }
    showStopped();
  });

  $('clear-btn').addEventListener('click', () => setConfirmState('clear'));
  $('clear-cancel').addEventListener('click', () => setConfirmState('none'));
  $('clear-confirm').addEventListener('click', async () => {
    $('clear-confirm').disabled = true;
    const r = await api('/ui/api/logs/clear', { method: 'POST' });
    $('clear-confirm').disabled = false;
    setConfirmState('none');
    if (!r.ok) {
      setMsg('logs-msg', r.data.error || 'Failed to clear logs.', true);
      return;
    }
    allLogs = [];
    expandedKey = '';
    setMsg('logs-msg', 'Logs cleared.', false);
    renderLogs();
  });

  $('export-csv').addEventListener('click', () => {
    const rows = getFilteredLogs();
    if (!rows.length) return;
    const header = ['timestamp_utc', 'action', 'command_or_path', 'status', 'blocked', 'duration_ms', 'client_ip', 'mode', 'read_only', 'no_root', 'host_root', 'effective_user', 'error'];
    const lines = [header.join(',')];
    for (const e of rows) {
      lines.push([
        e.time || '',
        e.action || e.method || '',
        e.command || '',
        e.status || '',
        e.blocked ? 'true' : 'false',
        e.durationMs !== undefined ? e.durationMs : '',
        e.ip || '',
        e.mode || '',
        e.readOnly === undefined ? '' : (e.readOnly ? 'true' : 'false'),
        e.noRoot === undefined ? '' : (e.noRoot ? 'true' : 'false'),
        e.hostRoot || '',
        e.effectiveUser || '',
        e.error || '',
      ].map(csvCell).join(','));
    }
    const nl = String.fromCharCode(10);
    downloadFile('fik-audit-log.csv', lines.join(nl) + nl, 'text/csv;charset=utf-8');
    setMsg('logs-msg', 'Exported CSV.', false);
  });

  $('export-json').addEventListener('click', () => {
    const rows = getFilteredLogs();
    if (!rows.length) return;
    const nl = String.fromCharCode(10);
    downloadFile('fik-audit-log.json', JSON.stringify(rows, null, 2) + nl, 'application/json;charset=utf-8');
    setMsg('logs-msg', 'Exported JSON.', false);
  });

  for (const btn of $('log-status-filter').querySelectorAll('button')) {
    btn.addEventListener('click', () => {
      statusFilter = btn.getAttribute('data-status') || 'all';
      for (const b of $('log-status-filter').querySelectorAll('button')) {
        const active = b === btn;
        b.classList.toggle('active', active);
        b.setAttribute('aria-pressed', active ? 'true' : 'false');
      }
      renderLogs();
    });
  }

  $('refresh-all').addEventListener('click', async () => { const ok = await loadState(); if (ok && !$('app-view').classList.contains('is-locked')) await loadLogs(); });
  $('logs-refresh').addEventListener('click', loadLogs);
  $('log-filter').addEventListener('input', renderLogs);
  $('auto-refresh').addEventListener('change', (ev) => {
    if (ev.target.checked && !timer && !stopped) timer = setInterval(loadLogs, 3000);
    if (!ev.target.checked && timer) { clearInterval(timer); timer = null; }
  });

  for (const k of PERM_KEYS) {
    $('perm-' + k).addEventListener('change', async () => {
      syncSwitchLabels();
      const body = {
        readOnly: $('perm-readOnly').checked,
        noShell: $('perm-noShell').checked,
        noSudo: $('perm-noSudo').checked,
        noRoot: $('perm-noRoot').checked,
      };
      const r = await api('/ui/api/permissions', { method: 'POST', body });
      if (!r.ok) { setMsg('perm-msg', r.data.error || 'Failed to save permissions.', true); await loadState(); return; }
      setMsg('perm-msg', 'Permissions updated.', false);
      showApp(r.data);
    });
  }

  for (const btn of $('ka-buttons').querySelectorAll('button')) {
    btn.addEventListener('click', async () => {
      const mode = btn.getAttribute('data-ka');
      const r = await api('/ui/api/keepalive', { method: 'POST', body: { mode } });
      if (!r.ok) { setMsg('ka-msg', r.data.error || 'Failed to update keepalive.', true); return; }
      setMsg('ka-msg', 'Keepalive set to ' + mode + '.', false);
      showApp(r.data);
    });
  }

  $('pw-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const nw = $('pw-new').value;
    const conf = $('pw-confirm').value;
    if (nw.length < 6) { setMsg('pw-msg', 'New password must be at least 6 characters.', true); return; }
    if (nw !== conf) { setMsg('pw-msg', 'New passwords do not match.', true); return; }
    const payload = { newPassword: nw };
    if (isSetupMode) {
      const name = $('pw-name').value.trim();
      if (!name) { setMsg('pw-msg', 'Please enter a display name.', true); return; }
      payload.adminName = name;
    } else {
      payload.currentPassword = $('pw-cur').value;
    }
    const btn = $('pw-submit');
    if (btn) btn.disabled = true;
    const r = await api('/ui/api/password', { method: 'POST', body: payload });
    if (btn) btn.disabled = false;
    if (!r.ok) { setMsg('pw-msg', r.data.error || 'Failed to update password.', true); return; }
    $('pw-name').value = '';
    $('pw-cur').value = '';
    $('pw-new').value = '';
    $('pw-confirm').value = '';
    csrf = r.data.csrf || csrf;
    setMsg('pw-msg', isSetupMode ? 'Admin account created.' : 'Password updated.', false);
    const ok = await loadState();
    if (ok) await loadLogs();
  });

  loadState().then((ok) => { if (ok) loadLogs(); });
})();
</script>
</body>
</html>"""


def detect_keepalive_tools() -> dict[str, bool]:
    return {
        "tmux": bool(shutil.which("tmux")),
        "screen": bool(shutil.which("screen")),
        "nohup": bool(shutil.which("nohup")),
    }


def stop_keepalive_worker(runtime: dict[str, Any]) -> None:
    with runtime["lock"]:
        ev = runtime.get("kaStop")
        if ev is not None:
            ev.set()
            runtime["kaStop"] = None
        pid = runtime.get("kaPid")
        runtime["kaPid"] = None
    if pid:
        kill_pid(pid)
    for cmd in (["tmux", "kill-session", "-t", KA_SESSION_NAME], ["screen", "-S", KA_SESSION_NAME, "-X", "quit"]):
        try:
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            pass


def apply_keepalive_mode(runtime: dict[str, Any], port: int, mode: str) -> None:
    if mode not in ("off", "ping", "tmux", "screen", "nohup"):
        raise ValueError("Invalid keepalive mode. Use off, ping, tmux, screen, or nohup.")
    stop_keepalive_worker(runtime)
    with runtime["lock"]:
        runtime["kaMode"] = "off"

    if mode == "off":
        st = read_state()
        if st:
            st["keepalivePid"] = None
            st["keepaliveMode"] = "off"
            write_state(st)
        return

    if mode == "ping":
        stop_ev = threading.Event()

        def do_ping() -> None:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5):
                    pass
                with runtime["lock"]:
                    runtime["kaLastPingAt"] = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
                    runtime["kaPingCount"] = int(runtime["kaPingCount"]) + 1
            except Exception:
                pass

        do_ping()

        def loop() -> None:
            while not stop_ev.wait(60.0):
                do_ping()

        t = threading.Thread(target=loop, daemon=True)
        t.start()
        with runtime["lock"]:
            runtime["kaStop"] = stop_ev
            runtime["kaMode"] = "ping"
        st = read_state()
        if st:
            st["keepalivePid"] = None
            st["keepaliveMode"] = "ping"
            write_state(st)
        return

    avail = detect_keepalive_tools()
    if not avail.get(mode):
        raise ValueError(f"{mode} is not installed on this host.")
    ping_cmd = f"while true; do curl -fsS --max-time 5 http://127.0.0.1:{port}/health >/dev/null 2>&1 || true; sleep 60; done"
    pid: int | None = None
    if mode == "tmux":
        subprocess.Popen(["tmux", "new-session", "-d", "-s", KA_SESSION_NAME, "--", "sh", "-c", ping_cmd],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    elif mode == "screen":
        subprocess.Popen(["screen", "-dmS", KA_SESSION_NAME, "sh", "-c", ping_cmd],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    else:
        proc = subprocess.Popen(["nohup", "sh", "-c", ping_cmd],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        pid = proc.pid
    with runtime["lock"]:
        runtime["kaPid"] = pid
        runtime["kaMode"] = mode
        runtime["kaLastPingAt"] = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        runtime["kaPingCount"] = int(runtime["kaPingCount"]) + 1
    st = read_state()
    if st:
        st["keepalivePid"] = pid
        st["keepaliveMode"] = mode
        write_state(st)


def build_ui_state_payload(config: dict[str, Any], runtime: dict[str, Any], csrf: str, must_change_password: bool = False) -> dict[str, Any]:
    st = read_state()
    avail = detect_keepalive_tools()
    now = time.time()
    is_root = is_running_as_root()
    with runtime["lock"]:
        expires_at = float(runtime.get("sessionExpiresAt") or 0.0)
        startup_exp = float(runtime.get("startupCodeExpiresAt") or 0.0)
        pw_changed = bool(runtime["passwordChanged"])
        remaining_sec = max(0, int(expires_at - now)) if expires_at else None
        return {
            "ok": True,
            "version": VERSION,
            "mode": current_mode_label(config),
            "permissions": {
                "readOnly": bool(config.get("readOnly")),
                "noShell": bool(config.get("noShell")),
                "noSudo": bool(config.get("noSudo")),
                "noRoot": bool(config.get("noRoot")),
            },
            "runningAsRoot": is_root,
            "privilegesDropped": is_root and bool(config.get("noRoot")),
            "effectiveUser": get_effective_user(config),
            "adminName": str(runtime.get("adminName") or ""),
            "passwordChanged": pw_changed,
            "mustChangePassword": bool(must_change_password),
            "minPasswordLength": UI_MIN_PASSWORD_LEN,
            "startupCodeExpiresAt": datetime.fromtimestamp(startup_exp, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z") if (not pw_changed and startup_exp) else None,
            "expiresAt": datetime.fromtimestamp(expires_at, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z") if expires_at else None,
            "remainingSec": remaining_sec,
            "keepalive": {
                "mode": runtime["kaMode"],
                "pid": runtime["kaPid"],
                "lastPingAt": runtime["kaLastPingAt"],
                "pingCount": runtime["kaPingCount"],
                "available": avail,
            },
            "home": config["home"],
            "mcpUrl": str(st.get("mcpUrl") or "") if st else "",
            "apiUrl": str(st.get("apiUrl") or "") if st else "",
            "startedAt": str(st.get("startedAt") or "") if st else "",
            "csrf": csrf,
        }


def record_activity(runtime: dict[str, Any], entry: dict[str, Any]) -> None:
    with runtime["lock"]:
        runtime["activity"].insert(0, entry)
        del runtime["activity"][MAX_ACTIVITY_LOGS:]


def new_runtime(ui_password: str = "", startup_code_ttl_sec: int | None = None, max_lifetime_sec: int | None = None) -> dict[str, Any]:
    now = time.time()
    ttl = parse_startup_code_ttl_sec() if startup_code_ttl_sec is None else startup_code_ttl_sec
    life = parse_max_lifetime_sec() if max_lifetime_sec is None else max_lifetime_sec
    salt = secrets.token_hex(16)
    return {
        "lock": threading.Lock(),
        "uiSalt": salt,
        "uiPassHash": hash_ui_password(salt, ui_password) if ui_password else "",
        "passwordChanged": False,
        "adminName": "",
        "startupCodeExpiresAt": now + ttl,
        "sessionStartedAt": now,
        "sessionExpiresAt": now + life,
        "uiSessions": {},
        "failCount": 0,
        "lockUntil": 0.0,
        "lastFailAt": 0.0,
        "activity": [],
        "kaMode": "off",
        "kaStop": None,
        "kaPid": None,
        "kaLastPingAt": None,
        "kaPingCount": 0,
        "port": 0,
    }


def make_handler(config: dict[str, Any], runtime: dict[str, Any] | None = None):
    rt = runtime if runtime is not None else new_runtime(str(config.get("uiPassword") or ""))

    class FikHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def send_json(self, status: int, data: Any, extra_headers: dict[str, str] | None = None) -> None:
            self._audit_status = status
            body = json.dumps(data, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            mcp_proto = getattr(self, "_mcp_proto_header", "")
            if mcp_proto:
                self.send_header("MCP-Protocol-Version", mcp_proto)
            if extra_headers:
                for hk, hv in extra_headers.items():
                    self.send_header(hk, hv)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def send_html(self, status: int, html: str) -> None:
            self._audit_status = status
            body = html.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'",
            )
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length < 0:
                raise ValueError("Invalid Content-Length header.")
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
            started = time.monotonic()
            self._audit_status = 0
            self._mcp_proto_header = ""
            detail = "-"
            cmd_summary = ""
            blocked_err = ""
            parsed = urllib.parse.urlparse(self.path)
            pathname = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)
            cf_ip = (self.headers.get("CF-Connecting-IP") or "").strip()
            xff = (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
            remote = self.client_address[0] if self.client_address else ""
            ip = cf_ip or xff or remote

            try:
                if rt.get("sessionExpiresAt") and time.time() >= float(rt["sessionExpiresAt"]):
                    self.send_json(410, {"error": "Session expired (maximum lifetime reached). Run start fik for a new session."})
                    return

                if pathname == "/health" and method == "GET":
                    self.send_json(200, {"ok": True, "service": "fik"})
                    return

                if pathname in ("/", "/ui") and method == "GET":
                    self.send_html(200, render_web_ui_html())
                    return

                if pathname.startswith("/ui/api/"):
                    if verify_bearer(self.headers, config["apiKey"]):
                        self.send_json(403, {"error": "Agent API key cannot access Web UI controls or change password."})
                        return
                    try:
                        if pathname == "/ui/api/login" and method == "POST":
                            retry_after = check_global_lockout(rt)
                            if retry_after > 0:
                                self.send_json(429, {"error": f"Too many failed attempts. Locked for {retry_after} seconds."}, {"Retry-After": str(retry_after)})
                                return
                            body = self.read_json()
                            with rt["lock"]:
                                pw_changed = bool(rt["passwordChanged"])
                                startup_exp = float(rt.get("startupCodeExpiresAt") or 0.0)
                            if not pw_changed and startup_exp and time.time() > startup_exp:
                                self.send_json(401, {"error": "Startup password expired. Run start fik again to generate a new code."})
                                return
                            if not rt["uiPassHash"] or not verify_ui_password(rt, body.get("password")):
                                lock_wait = record_global_auth_failure(rt)
                                if lock_wait > 0:
                                    self.send_json(429, {"error": f"Too many failed attempts. Locked for {lock_wait} seconds."}, {"Retry-After": str(lock_wait)})
                                    return
                                self.send_json(401, {"error": "Invalid password."})
                                return
                            reset_global_auth_failures(rt)
                            with rt["lock"]:
                                token = secrets.token_hex(32)
                                csrf = secrets.token_hex(24)
                                pw_changed = bool(rt["passwordChanged"])
                                must_change = not pw_changed
                                rt["uiSessions"][token] = {"csrf": csrf, "mustChangePassword": must_change, "expiresAt": time.time() + UI_SESSION_TTL_SEC}
                            secure = "; Secure" if is_https_request(self.headers) else ""
                            self.send_json(
                                200,
                                {"ok": True, "csrf": csrf, "passwordChanged": pw_changed, "mustChangePassword": must_change},
                                {"Set-Cookie": f"fik_ui={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400{secure}"},
                            )
                            return

                        sess_pair = get_ui_session(self.headers, rt)
                        if sess_pair is None:
                            self.send_json(401, {"error": "Authentication required."})
                            return
                        sess_token, sess = sess_pair

                        if method == "POST":
                            hdr_csrf = str(self.headers.get("X-FIK-CSRF") or "")
                            if not hdr_csrf or not hmac.compare_digest(sha256(hdr_csrf), sha256(str(sess["csrf"]))):
                                self.send_json(403, {"error": "Invalid CSRF token."})
                                return

                        if pathname == "/ui/api/logout" and method == "POST":
                            with rt["lock"]:
                                rt["uiSessions"].pop(sess_token, None)
                            secure = "; Secure" if is_https_request(self.headers) else ""
                            self.send_json(
                                200,
                                {"ok": True},
                                {"Set-Cookie": f"fik_ui=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure}"},
                            )
                            return
                        if pathname == "/ui/api/state" and method == "GET":
                            self.send_json(200, build_ui_state_payload(config, rt, str(sess["csrf"]), bool(sess.get("mustChangePassword"))))
                            return
                        if pathname == "/ui/api/password" and method == "POST":
                            retry_after = check_global_lockout(rt)
                            if retry_after > 0:
                                self.send_json(429, {"error": f"Too many failed attempts. Locked for {retry_after} seconds."}, {"Retry-After": str(retry_after)})
                                return
                            body = self.read_json()
                            with rt["lock"]:
                                pw_changed_now = bool(rt["passwordChanged"])
                                cur_admin_name = str(rt.get("adminName") or "")
                            can_skip_current = bool(sess.get("mustChangePassword")) and (not pw_changed_now) and ("currentPassword" not in body or body.get("currentPassword") is None)
                            if not can_skip_current:
                                if not verify_ui_password(rt, body.get("currentPassword")):
                                    lock_wait = record_global_auth_failure(rt)
                                    if lock_wait > 0:
                                        self.send_json(429, {"error": f"Too many failed attempts. Locked for {lock_wait} seconds."}, {"Retry-After": str(lock_wait)})
                                        return
                                    self.send_json(401, {"error": "Current password is incorrect."})
                                    return
                            next_pw = body.get("newPassword") if isinstance(body.get("newPassword"), str) else ""
                            if len(next_pw) < UI_MIN_PASSWORD_LEN or len(next_pw) > 128:
                                self.send_json(400, {"error": f"New password must be {UI_MIN_PASSWORD_LEN}-128 characters."})
                                return
                            next_admin_name = cur_admin_name or "admin"
                            if isinstance(body.get("adminName"), str):
                                cleaned_name = re.sub(r"[\x00-\x1f\x7f]", "", body["adminName"]).strip()[:48]
                                if not cleaned_name:
                                    self.send_json(400, {"error": "Display name cannot be empty."})
                                    return
                                next_admin_name = cleaned_name
                            reset_global_auth_failures(rt)
                            new_csrf = secrets.token_hex(24)
                            with rt["lock"]:
                                salt = secrets.token_hex(16)
                                rt["uiSalt"] = salt
                                rt["uiPassHash"] = hash_ui_password(salt, next_pw)
                                rt["passwordChanged"] = True
                                rt["adminName"] = next_admin_name
                                rt["startupCodeExpiresAt"] = 0.0
                                rt["uiSessions"].clear()
                                rt["uiSessions"][sess_token] = {"csrf": new_csrf, "mustChangePassword": False, "expiresAt": time.time() + UI_SESSION_TTL_SEC}
                            st = read_state()
                            if st:
                                st["uiPasswordChanged"] = True
                                write_state(st)
                            self.send_json(200, {"ok": True, "csrf": new_csrf, "mustChangePassword": False, "adminName": next_admin_name})
                            return

                        if sess.get("mustChangePassword"):
                            self.send_json(403, {"error": "Password change required before accessing controls or logs."})
                            return

                        if pathname == "/ui/api/logs" and method == "GET":
                            try:
                                raw_limit = int(qs.get("limit", ["100"])[0])
                            except (TypeError, ValueError):
                                raw_limit = 100
                            limit = min(max(raw_limit, 1), MAX_ACTIVITY_LOGS)
                            with rt["lock"]:
                                entries = list(rt["activity"][:limit])
                            self.send_json(200, {"ok": True, "entries": entries})
                            return
                        if pathname == "/ui/api/logs/clear" and method == "POST":
                            clear_audit_logs(rt)
                            self.send_json(200, {"ok": True, "cleared": True})
                            return
                        if pathname == "/ui/api/stop" and method == "POST":
                            self.send_json(200, {"ok": True, "stopping": True})
                            stopper = rt.get("onShutdown")
                            if callable(stopper):
                                threading.Timer(0.15, stopper, args=("stopped-via-web-ui",)).start()
                            return
                        if pathname == "/ui/api/permissions" and method == "POST":
                            body = self.read_json()
                            with rt["lock"]:
                                for key in ("readOnly", "noShell", "noSudo", "noRoot"):
                                    if isinstance(body.get(key), bool):
                                        config[key] = body[key]
                                st = read_state()
                                if st:
                                    st["mode"] = current_mode_label(config)
                                    st["permissions"] = {
                                        "readOnly": bool(config.get("readOnly")),
                                        "noShell": bool(config.get("noShell")),
                                        "noSudo": bool(config.get("noSudo")),
                                        "noRoot": bool(config.get("noRoot")),
                                    }
                                    write_state(st)
                            self.send_json(200, build_ui_state_payload(config, rt, str(sess["csrf"]), False))
                            return
                        if pathname == "/ui/api/keepalive" and method == "POST":
                            body = self.read_json()
                            apply_keepalive_mode(rt, int(rt.get("port") or 0), str(body.get("mode") or "off"))
                            self.send_json(200, build_ui_state_payload(config, rt, str(sess["csrf"]), False))
                            return
                        self.send_json(404, {"error": "Not found."})
                        return
                    except Exception as exc:
                        self.send_json(400, {"error": str(exc)})
                        return

                if not verify_bearer(self.headers, config["apiKey"]):
                    self.send_json(401, {"error": "Unauthorized. Provide Authorization: Bearer <api_key>."})
                    return

                if pathname == "/mcp":
                    req_proto = (self.headers.get("MCP-Protocol-Version") or "").strip()
                    self._mcp_proto_header = req_proto if req_proto in SUPPORTED_MCP_VERSIONS else SUPPORTED_MCP_VERSIONS[0]
                    if method == "GET":
                        self.send_json(200, {
                            "name": "fik-host",
                            "version": VERSION,
                            "transport": "streamable-http",
                            "protocolVersions": SUPPORTED_MCP_VERSIONS,
                            "tools": [t["name"] for t in get_tool_definitions(config)],
                        })
                        return
                    if method == "POST":
                        body = self.read_json()
                        rpc_method = body.get("method")
                        if isinstance(rpc_method, str):
                            params = body.get("params")
                            if rpc_method == "tools/call" and isinstance(params, dict) and isinstance(params.get("name"), str):
                                detail = f"tools/call:{params['name']}"
                                cmd_summary = summarize_command_detail(params["name"], params.get("arguments"))
                            else:
                                detail = rpc_method
                        reply = handle_mcp_rpc(config, body)
                        if reply is None:
                            self._audit_status = 204
                            self.send_response(204)
                            self.send_header("MCP-Protocol-Version", self._mcp_proto_header)
                            self.end_headers()
                            return
                        res_obj = reply.get("result") if isinstance(reply, dict) else None
                        if isinstance(res_obj, dict) and res_obj.get("isError"):
                            content = res_obj.get("content")
                            if isinstance(content, list) and content and isinstance(content[0], dict):
                                blocked_err = str(content[0].get("text") or "")[:140]
                        self.send_json(200, reply)
                        return
                    self.send_json(405, {"error": "Use POST for MCP JSON-RPC requests."})
                    return

                if pathname == "/api/v1/host/info" and method == "GET":
                    self.send_json(200, run_host_info(config))
                elif pathname == "/api/v1/logs/tail" and method == "GET":
                    cmd_summary = summarize_command_detail(pathname, {"path": qs.get("path", ["tunnel"])[0]})
                    self.send_json(200, run_log_tail(config, qs.get("path", ["tunnel"])[0], qs.get("lines", ["50"])[0]))
                elif pathname == "/api/v1/proc/list" and method == "GET":
                    self.send_json(200, run_proc_list(config))
                elif pathname == "/api/v1/cron/list" and method == "GET":
                    self.send_json(200, run_cron_list(config))
                elif pathname == "/api/v1/fs/list" and method == "GET":
                    cmd_summary = summarize_command_detail(pathname, {"path": qs.get("path", ["."])[0]})
                    self.send_json(200, run_fs_list(config, qs.get("path", ["."])[0]))
                elif pathname == "/api/v1/fs/search" and method == "GET":
                    content_flag = qs.get("content", ["false"])[0].lower() in ("true", "1")
                    cmd_summary = summarize_command_detail(pathname, {"query": qs.get("query", [""])[0], "path": qs.get("path", ["."])[0]})
                    self.send_json(200, run_fs_search(config, qs.get("query", [""])[0], qs.get("path", ["."])[0], content_flag, qs.get("maxResults", ["50"])[0]))
                elif pathname == "/api/v1/fs/read" and method == "GET":
                    cmd_summary = summarize_command_detail(pathname, {"path": qs.get("path", [""])[0]})
                    self.send_json(200, run_fs_read(config, qs.get("path", [""])[0]))
                elif pathname == "/api/v1/fs/write" and method == "POST":
                    body = self.read_json()
                    cmd_summary = summarize_command_detail(pathname, body)
                    self.send_json(200, run_fs_write(config, body.get("path"), body.get("content")))
                elif pathname == "/api/v1/fs/patch" and method == "POST":
                    body = self.read_json()
                    cmd_summary = summarize_command_detail(pathname, body)
                    self.send_json(200, run_fs_patch(config, body.get("path"), body.get("search"), body.get("replace"), bool(body.get("replaceAll", False))))
                elif pathname == "/api/v1/fs/delete" and method == "DELETE":
                    body = self.read_json()
                    rel = body.get("path") or qs.get("path", [""])[0]
                    cmd_summary = summarize_command_detail(pathname, {"path": rel})
                    self.send_json(200, run_fs_delete(config, rel, bool(body.get("recursive", False))))
                elif pathname == "/api/v1/cpanel/uapi" and method == "POST":
                    body = self.read_json()
                    cmd_summary = summarize_command_detail(pathname, body)
                    self.send_json(200, run_cpanel_uapi(config, body.get("module"), body.get("func"), body.get("args")))
                elif pathname == "/api/v1/shell/exec" and method == "POST":
                    body = self.read_json()
                    cmd_summary = summarize_command_detail(pathname, body)
                    self.send_json(200, run_shell_exec(config, body.get("command"), body.get("cwd", "."), body.get("timeoutMs", 30000)))
                else:
                    self.send_json(404, {"error": "Not found."})
            except Exception as exc:
                blocked_err = str(exc)[:140]
                self.send_json(400, {"error": str(exc)})
            finally:
                skip_log = (pathname == "/health" and method == "GET") or pathname in ("/", "/ui") or pathname.startswith("/ui/api/")
                if not skip_log:
                    elapsed_ms = max(0, int((time.monotonic() - started) * 1000))
                    log_detail = f"{detail} {cmd_summary}" if cmd_summary else detail
                    mode_label = current_mode_label(config)
                    eff_user = get_effective_user(config)
                    mode_tok = re.sub(r"\s+", "", mode_label)
                    meta_str = f"mode={sanitize_log_token(mode_tok, 40)} root={sanitize_log_token(config['home'], 80)} user={sanitize_log_token(eff_user, 32)}"
                    append_audit_log(self._audit_status, elapsed_ms, method, pathname, log_detail, ip, meta_str)
                    now_iso = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
                    record_activity(rt, {
                        "time": now_iso,
                        "status": self._audit_status,
                        "durationMs": elapsed_ms,
                        "method": method,
                        "path": pathname,
                        "action": detail if detail != "-" else f"{method} {pathname}",
                        "command": cmd_summary or pathname,
                        "blocked": bool(blocked_err),
                        "error": blocked_err,
                        "ip": ip,
                        "mode": mode_label,
                        "readOnly": bool(config.get("readOnly")),
                        "noRoot": bool(config.get("noRoot")),
                        "hostRoot": config["home"],
                        "effectiveUser": eff_user,
                    })

        def do_GET(self) -> None:
            self.handle_request("GET")

        def do_POST(self) -> None:
            self.handle_request("POST")

        def do_DELETE(self) -> None:
            self.handle_request("DELETE")

    return FikHandler


def download_binary(url: str, dest: Path) -> None:
    errors: list[str] = []
    for cmd in [
        ["curl", "-4", "-fL", "--show-error", "--connect-timeout", "15", "--retry", "2", url, "-o", str(dest)],
        ["curl", "-fL", "--show-error", "--connect-timeout", "15", "--retry", "1", url, "-o", str(dest)],
    ]:
        try:
            subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=180)
            return
        except Exception as exc:
            detail = getattr(exc, "stderr", "") or str(exc)
            errors.append(f"{cmd[0]}{' -4' if '-4' in cmd else ''}: {str(detail).strip()}")
            dest.unlink(missing_ok=True)

    try:
        req = urllib.request.Request(url, headers={"User-Agent": f"fik/{VERSION}"})
        with urllib.request.urlopen(req, timeout=180) as resp, open(dest, "wb") as out:
            shutil.copyfileobj(resp, out)
        return
    except Exception as exc:
        errors.append(f"urllib: {exc}")
        dest.unlink(missing_ok=True)

    try:
        subprocess.run(
            ["wget", "-q", "--timeout=20", "--tries=2", "-O", str(dest), url],
            check=True,
            capture_output=True,
            text=True,
            timeout=180,
        )
        return
    except Exception as exc:
        detail = getattr(exc, "stderr", "") or str(exc)
        errors.append(f"wget: {str(detail).strip()}")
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
            max_extract_bytes = 200 * 1024 * 1024
            extracted = False
            tmp = BIN_DIR / "cloudflared.tmp"
            with tarfile.open(tgz, "r:gz") as tf:
                for member in tf.getmembers():
                    if os.path.basename(member.name) != "cloudflared" or not member.isfile():
                        continue
                    if member.size > max_extract_bytes:
                        raise RuntimeError("cloudflared archive entry exceeds size limit.")
                    src = tf.extractfile(member)
                    if src is None:
                        continue
                    try:
                        with open(tmp, "wb") as dst:
                            shutil.copyfileobj(src, dst)
                    finally:
                        src.close()
                    if tmp.stat().st_size < 1024 * 1024:
                        size = tmp.stat().st_size
                        tmp.unlink(missing_ok=True)
                        raise RuntimeError(f"Extracted cloudflared binary is unexpectedly small ({size} bytes).")
                    os.chmod(tmp, 0o755)
                    tmp.replace(local_bin)
                    extracted = True
                    break
            if not extracted:
                tmp.unlink(missing_ok=True)
                raise RuntimeError("cloudflared binary not found in downloaded archive.")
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


def _start_tunnel_attempt(cloudflared_bin: str, local_port: int, extra_args: list[str], timeout_sec: float) -> tuple[str, int]:
    # Redirect stdout/stderr to a regular file (never a pipe) so cloudflared cannot
    # hit SIGPIPE/EPIPE and exit after "start fik" returns to the shell prompt.
    with open(TUNNEL_LOG_FILE, "w", encoding="utf-8") as log_file:
        os.chmod(TUNNEL_LOG_FILE, 0o600)
        proc = subprocess.Popen(
            [cloudflared_bin, "tunnel", "--no-autoupdate", *extra_args, "--url", f"http://127.0.0.1:{local_port}"],
            stdin=subprocess.DEVNULL,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )

    pattern = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com", re.IGNORECASE)
    deadline = time.time() + timeout_sec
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
    time.sleep(0.25)
    tail = read_log_tail(TUNNEL_LOG_FILE)
    raise RuntimeError(
        "Timed out waiting for Cloudflare tunnel URL. Check ~/.fik/tunnel.log"
        + (f"\n{tail}" if tail else "")
    )


def start_tunnel(cloudflared_bin: str, local_port: int) -> tuple[str, int]:
    try:
        return _start_tunnel_attempt(cloudflared_bin, local_port, [], 30.0)
    except RuntimeError as first_err:
        print("[fik] Tunnel timed out or failed on default protocol; retrying with --protocol http2...")
        try:
            return _start_tunnel_attempt(cloudflared_bin, local_port, ["--protocol", "http2"], 45.0)
        except RuntimeError as second_err:
            first_line = str(first_err).splitlines()[0] if str(first_err) else str(first_err)
            raise RuntimeError(f"{second_err}\n(First attempt: {first_line})") from second_err


def probe_url_status(url: str, timeout_sec: int = 6, bearer_token: str = "") -> dict[str, Any]:
    last_err = ""
    if shutil.which("curl"):
        try:
            args = ["curl", "-4", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--connect-timeout", "4", "--max-time", str(timeout_sec)]
            stdin_data = None
            if bearer_token:
                args.extend(["-K", "-"])
                safe = bearer_token.replace("\r", "").replace("\n", "").replace('"', "").replace("\\", "")
                stdin_data = f'header = "Authorization: Bearer {safe}"\n'
            args.append(url)
            proc = subprocess.run(
                args,
                input=stdin_data,
                capture_output=True,
                text=True,
                timeout=timeout_sec + 2,
                shell=False,
            )
            code_str = proc.stdout.strip()
            if code_str.isdigit() and int(code_str) > 0:
                code = int(code_str)
                return {"ok": code == 200, "status": code, "via": "curl -4"}
            last_err = (proc.stderr or "").strip()
        except Exception as exc:
            last_err = str(exc)
    try:
        headers = {"User-Agent": f"fik/{VERSION}"}
        if bearer_token:
            headers["Authorization"] = f"Bearer {bearer_token}"
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            return {"ok": resp.status == 200, "status": resp.status, "via": "urllib"}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "status": exc.code, "via": "urllib"}
    except Exception as exc:
        return {"ok": False, "status": 0, "error": last_err or str(exc)}


def probe_public_health(tunnel_url: str) -> dict[str, Any]:
    health_url = f"{tunnel_url}/health"
    last: dict[str, Any] = {"ok": False, "status": 0, "error": "no attempt"}
    for attempt in range(6):
        last = probe_url_status(health_url, 5)
        if last.get("ok"):
            return last
        if attempt < 5:
            time.sleep(2)
    return last


def probe_public_auth(tunnel_url: str, api_key: str) -> dict[str, Any]:
    last: dict[str, Any] = {"ok": False, "status": 0, "error": "no attempt"}
    for attempt in range(3):
        last = probe_url_status(f"{tunnel_url}/mcp", 5, api_key)
        if last.get("ok") or last.get("status") == 401:
            return last
        if attempt < 2:
            time.sleep(1.5)
    return last


def write_bg_status(payload: dict[str, Any]) -> None:
    try:
        ensure_dirs()
        BG_STATUS_FILE.write_text(json.dumps(payload), encoding="utf-8")
        os.chmod(BG_STATUS_FILE, 0o600)
    except OSError:
        pass


def read_bg_status() -> dict[str, Any] | None:
    try:
        return json.loads(BG_STATUS_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def detect_background_method() -> str:
    if shutil.which("tmux"):
        return "tmux"
    if shutil.which("screen"):
        return "screen"
    return "nohup"


def launch_background(flags: dict[str, Any]) -> None:
    ensure_dirs()
    if stop_existing_session():
        print("[fik] Stopped previous session.")
    method = detect_background_method()
    script_path = os.path.abspath(__file__)
    child_args = [
        sys.executable, script_path, "start", "--bg-child",
        "--port", str(flags["port"]),
        "--home", flags["home"],
        "--max-lifetime", str(flags["maxLifetimeMin"]),
    ]
    child_args.append("--read-only" if flags["readOnly"] else "--allow-write")
    if flags["noShell"]:
        child_args.append("--no-shell")
    child_args.append("--no-sudo" if flags["noSudo"] else "--allow-sudo")
    child_args.append("--no-root" if flags["noRoot"] else "--allow-root")
    if flags["noTunnel"]:
        child_args.append("--no-tunnel")

    try:
        BG_LOG_FILE.write_text("", encoding="utf-8")
        os.chmod(BG_LOG_FILE, 0o600)
    except OSError:
        pass
    write_bg_status({"status": "launching", "method": method, "startedAt": time.time()})

    shell_wrap = 'log="$1"; shift; exec "$@" >"$log" 2>&1'
    child_env = os.environ.copy()
    child_env["PYTHONUNBUFFERED"] = "1"
    if method == "tmux":
        subprocess.run(["tmux", "kill-session", "-t", BG_SESSION_NAME], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.Popen(["tmux", "new-session", "-d", "-s", BG_SESSION_NAME, "--", "sh", "-c", shell_wrap, "_", str(BG_LOG_FILE), *child_args],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, env=child_env)
    elif method == "screen":
        subprocess.run(["screen", "-S", BG_SESSION_NAME, "-X", "quit"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.Popen(["screen", "-dmS", BG_SESSION_NAME, "sh", "-c", shell_wrap, "_", str(BG_LOG_FILE), *child_args],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, env=child_env)
    else:
        with open(BG_LOG_FILE, "w", encoding="utf-8") as log_f:
            os.chmod(BG_LOG_FILE, 0o600)
            cmd = ["nohup", *child_args] if shutil.which("nohup") else child_args
            subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log_f, stderr=subprocess.STDOUT, start_new_session=True, env=child_env)

    print(f"[fik] Starting in background via {method}...", flush=True)
    deadline = time.time() + 240.0
    last_count = 0
    while time.time() < deadline:
        try:
            lines = [ln for ln in BG_LOG_FILE.read_text(encoding="utf-8", errors="replace").splitlines() if ln]
            while last_count < len(lines):
                line = lines[last_count]
                last_count += 1
                if line.startswith("[fik] ") and not line.startswith("[fik] Error:"):
                    print(line, flush=True)
        except OSError:
            pass
        st = read_state()
        if st and is_process_alive(st.get("serverPid")):
            st["backgroundMode"] = method
            st["sessionName"] = None if method == "nohup" else BG_SESSION_NAME
            write_state(st)
            bg_now = read_bg_status()
            display_st = dict(st)
            if bg_now and bg_now.get("uiPassword"):
                display_st["uiPassword"] = bg_now.pop("uiPassword")
                write_bg_status(bg_now)
            print_banner(display_st)
            return
        bg = read_bg_status()
        if bg and bg.get("status") == "error":
            raise RuntimeError(str(bg.get("error") or "Background start failed. Check ~/.fik/bg.log"))
        if bg and bg.get("pid") and not is_process_alive(bg.get("pid")) and not read_state():
            tail = read_log_tail(BG_LOG_FILE)
            raise RuntimeError("Background process exited early." + (f"\n{tail}" if tail else ""))
        time.sleep(0.2)
    tail = read_log_tail(BG_LOG_FILE)
    raise RuntimeError("Timed out waiting for background session." + (f"\n{tail}" if tail else ""))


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
    print(f"Web UI:   {state.get('uiUrl') or state['tunnelUrl'] + '/'}  (if NXDOMAIN: use 1.1.1.1 DNS or wait ~60s)")
    if state.get("uiPassword"):
        print(f"Password: {state['uiPassword']}  (expires in 5m; must change on first login, min 6 chars)")
    print(f"MCP URL:  {state['mcpUrl']}")
    print(f"API URL:  {state['apiUrl']}")
    print(f"API Key:  {state['apiKey']}")
    print(f"Header:   Authorization: Bearer {state['apiKey']}")
    print(f"Mode:     {state['mode']}  |  Root: {state['home']}")
    perms = state.get("permissions") or {}
    if is_running_as_root() and perms.get("noRoot") is not False and perms.get("readOnly") is False:
        drop = resolve_unprivileged_ids()
        if not is_dir_writable_by_ids(str(state["home"]), int(drop["uid"]), int(drop["gid"])):
            print(f"Warning:  Host root {state['home']} is not writable by {drop['user']} (fs_write/fs_patch/fs_delete will fail with EACCES). Pass --home <writable-dir> or use --read-only.")
    if state.get("expiresAt"):
        print(f"Expires:  {state['expiresAt']}  (max session lifetime)")
    if state.get("backgroundMode"):
        sess = f": {state['sessionName']}" if state.get("sessionName") else ""
        print(f"Session:  background ({state['backgroundMode']}{sess}) — safe to close terminal")
    else:
        print("Session:  detached — keeps running on exit (or --background)")
    print("")
    print("Agent Config (JSON):")
    print(json.dumps(cfg, indent=2))
    print(border)
    print("Link expired? Just run `start fik` again for a new key & tunnel.")
    print("Stop: fik stop   |   Status: fik status   |   Help: fik help   |   Check: fik doctor")
    print("")


def parse_args(argv: list[str]) -> tuple[str, dict[str, Any]]:
    args = argv[1:]
    command = "start"
    flags: dict[str, Any] = {
        "readOnly": is_running_as_root(),
        "noShell": False,
        "noSudo": True,
        "noRoot": True,
        "explicitReadOnly": False,
        "explicitNoSudo": False,
        "explicitNoRoot": False,
        "maxLifetimeMin": DEFAULT_MAX_LIFETIME_MIN,
        "noTunnel": False,
        "keepalive": False,
        "background": False,
        "bgChild": False,
        "showKey": False,
        "port": 0,
        "explicitHome": False,
        "home": str(Path.home()),
        "key": "",
        "logTarget": "audit",
        "logLines": 50,
    }
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in ("start", "stop", "status", "restart", "doctor", "logs", "update", "uninstall", "help", "serve", "version"):
            command = tok
        elif command == "logs" and tok in ("audit", "server", "tunnel", "bg", "fik"):
            flags["logTarget"] = tok
        elif tok == "fik":
            pass
        elif tok == "--read-only":
            flags["readOnly"] = True
            flags["explicitReadOnly"] = True
        elif tok == "--allow-write":
            if not flags["explicitReadOnly"]:
                flags["readOnly"] = False
        elif tok == "--no-shell":
            flags["noShell"] = True
        elif tok == "--no-sudo":
            flags["noSudo"] = True
            flags["explicitNoSudo"] = True
        elif tok == "--allow-sudo":
            if not flags["explicitNoSudo"]:
                flags["noSudo"] = False
        elif tok == "--no-root":
            flags["noRoot"] = True
            flags["explicitNoRoot"] = True
        elif tok == "--allow-root":
            if not flags["explicitNoRoot"]:
                flags["noRoot"] = False
        elif tok == "--no-tunnel":
            flags["noTunnel"] = True
        elif tok == "--keepalive":
            flags["keepalive"] = True
        elif tok in ("--background", "--bg"):
            flags["background"] = True
        elif tok == "--bg-child":
            flags["bgChild"] = True
        elif tok == "--show-key":
            flags["showKey"] = True
        elif tok == "--max-lifetime" and i + 1 < len(args):
            i += 1
            m = int(args[i])
            if m < 1 or m > MAX_LIFETIME_LIMIT_MIN:
                raise ValueError(f"Invalid --max-lifetime value. Use 1-{MAX_LIFETIME_LIMIT_MIN} minutes.")
            flags["maxLifetimeMin"] = m
        elif tok in ("-n", "--lines") and i + 1 < len(args):
            i += 1
            n = int(args[i])
            if n < 1 or n > 500:
                raise ValueError("Invalid --lines value. Use 1-500.")
            flags["logLines"] = n
        elif tok == "--port" and i + 1 < len(args):
            i += 1
            p = int(args[i])
            if p < 0 or p > 65535:
                raise ValueError("Invalid --port value. Use 0-65535.")
            flags["port"] = p
        elif tok == "--home" and i + 1 < len(args):
            i += 1
            flags["home"] = os.path.abspath(args[i])
            flags["explicitHome"] = True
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
    if not flags["explicitHome"] and command in ("start", "restart", "serve"):
        flags["home"] = resolve_default_host_root(bool(flags["noRoot"]), bool(flags["readOnly"]))
    return command, flags


def run_serve(flags: dict[str, Any]) -> None:
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
    api_key = os.environ.get("FIK_API_KEY") or flags["key"] or ""
    if not api_key:
        raise ValueError("Missing API key (expected FIK_API_KEY env or --key flag).")
    ui_password = os.environ.get("FIK_UI_PASSWORD") or generate_ui_password()
    max_lifetime_sec = parse_max_lifetime_sec(flags)
    config = {
        "apiKey": api_key,
        "uiPassword": ui_password,
        "readOnly": flags["readOnly"],
        "noShell": flags["noShell"],
        "noSudo": flags["noSudo"],
        "noRoot": flags["noRoot"],
        "home": flags["home"],
    }
    rt = new_runtime(ui_password, parse_startup_code_ttl_sec(), max_lifetime_sec)
    server = ThreadedHTTPServer(("127.0.0.1", flags["port"]), make_handler(config, rt))
    actual_port = server.server_address[1]
    rt["port"] = actual_port

    shutdown_once = threading.Event()

    def _do_shutdown(reason: str = "") -> None:
        if shutdown_once.is_set():
            return
        shutdown_once.set()
        stop_keepalive_worker(rt)
        if reason:
            append_audit_log(410, 0, "SYS", "/", reason, "127.0.0.1")
        st = read_state()
        if st and st.get("tunnelPid") and st.get("serverPid") == os.getpid():
            kill_pid(st["tunnelPid"])
        threading.Thread(target=server.shutdown, daemon=True).start()
        if reason:
            time.sleep(0.15)
            os._exit(0)

    rt["onShutdown"] = _do_shutdown
    life_timer = threading.Timer(float(max_lifetime_sec), _do_shutdown, args=("max-session-lifetime-expired",))
    life_timer.daemon = True
    life_timer.start()

    signal.signal(signal.SIGTERM, lambda _s, _f: _do_shutdown(""))
    signal.signal(signal.SIGINT, lambda _s, _f: _do_shutdown(""))
    expires_iso = datetime.fromtimestamp(float(rt["sessionExpiresAt"]), tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    sys.stdout.write(json.dumps({"ready": True, "port": actual_port, "pid": os.getpid(), "keyHash": sha256_hex(api_key), "expiresAt": expires_iso}) + "\n")
    sys.stdout.flush()
    server.serve_forever()


def run_start(flags: dict[str, Any]) -> None:
    if flags["background"] and not flags["bgChild"]:
        launch_background(flags)
        return

    ensure_dirs()
    if flags["bgChild"]:
        write_bg_status({"status": "starting", "pid": os.getpid()})
    elif stop_existing_session():
        print("[fik] Stopped previous session.")

    api_key = generate_api_key()
    ui_password = generate_ui_password()
    expected_key_hash = sha256_hex(api_key)
    mode = current_mode_label(flags)
    script_path = os.path.abspath(__file__)
    child_args = [
        sys.executable, script_path, "serve",
        "--port", str(flags["port"]),
        "--home", flags["home"],
        "--max-lifetime", str(flags["maxLifetimeMin"]),
    ]
    child_args.append("--read-only" if flags["readOnly"] else "--allow-write")
    if flags["noShell"]:
        child_args.append("--no-shell")
    child_args.append("--no-sudo" if flags["noSudo"] else "--allow-sudo")
    child_args.append("--no-root" if flags["noRoot"] else "--allow-root")

    child_env = os.environ.copy()
    child_env["FIK_API_KEY"] = api_key
    child_env["FIK_UI_PASSWORD"] = ui_password
    with open(SERVER_LOG_FILE, "w", encoding="utf-8") as srv_log, open(LOG_FILE, "a", encoding="utf-8") as err_log:
        os.chmod(SERVER_LOG_FILE, 0o600)
        server_proc = subprocess.Popen(
            child_args,
            stdin=subprocess.DEVNULL,
            stdout=srv_log,
            stderr=err_log,
            start_new_session=True,
            env=child_env,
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
    if info.get("keyHash") != expected_key_hash:
        kill_pid(info["pid"])
        raise RuntimeError("Local server key mismatch detected. Aborting start.")
    local_auth = probe_url_status(f"http://127.0.0.1:{info['port']}/mcp", 4, api_key)
    if not local_auth.get("ok"):
        kill_pid(info["pid"])
        detail = f"HTTP {local_auth['status']}" if local_auth.get("status") else str(local_auth.get("error") or "unreachable")
        raise RuntimeError(f"Local /mcp auth self-check failed ({detail}). Aborting start.")
    print(f"[fik] Local API + MCP server running on http://127.0.0.1:{info['port']}")

    tunnel_url = f"http://127.0.0.1:{info['port']}"
    tunnel_pid: int | None = None
    public_health = "local-only"
    if not flags["noTunnel"]:
        try:
            cf_bin = resolve_cloudflared()
            print("[fik] Opening temporary Cloudflare quick tunnel...")
            tunnel_url, tunnel_pid = start_tunnel(cf_bin, info["port"])
            check = probe_public_health(tunnel_url)
            if check.get("ok"):
                public_health = "ok"
                print(f"[fik] Public health check: OK (HTTP {check.get('status')})")
                auth_check = probe_public_auth(tunnel_url, api_key)
                if auth_check.get("ok"):
                    print(f"[fik] Public auth check: OK (HTTP {auth_check.get('status')})")
                else:
                    ad = f"HTTP {auth_check['status']}" if auth_check.get("status") else str(auth_check.get("error") or "unreachable")
                    print(f'[fik] Warning: Public auth check failed for {tunnel_url}/mcp ({ad}). Run "fik doctor" to inspect.')
            else:
                public_health = "unreachable"
                detail = f"HTTP {check['status']}" if check.get("status") else str(check.get("error") or "unreachable")
                print(f'[fik] Warning: Public health check failed for {tunnel_url}/health ({detail}). Tunnel may still be propagating or outbound HTTPS may be blocked. Run "fik doctor" to inspect.')
        except Exception:
            kill_pid(info["pid"])
            raise

    max_lifetime_sec = parse_max_lifetime_sec(flags)
    expires_at_iso = str(info.get("expiresAt") or datetime.fromtimestamp(time.time() + max_lifetime_sec, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"))
    prev_bg = read_bg_status() if flags["bgChild"] else None
    bg_method = prev_bg.get("method") if prev_bg else None
    state = {
        "version": VERSION,
        "runtime": "python",
        "serverPid": info["pid"],
        "tunnelPid": tunnel_pid,
        "workerPid": os.getpid() if flags["bgChild"] else None,
        "backgroundMode": bg_method,
        "sessionName": BG_SESSION_NAME if (bg_method and bg_method != "nohup") else None,
        "port": info["port"],
        "home": flags["home"],
        "mode": mode,
        "publicHealth": public_health,
        "tunnelUrl": tunnel_url,
        "uiUrl": f"{tunnel_url}/",
        "uiPassword": ui_password,
        "uiPasswordChanged": False,
        "mcpUrl": f"{tunnel_url}/mcp",
        "apiUrl": f"{tunnel_url}/api/v1",
        "apiKey": api_key,
        "permissions": {
            "readOnly": bool(flags["readOnly"]),
            "noShell": bool(flags["noShell"]),
            "noSudo": bool(flags["noSudo"]),
            "noRoot": bool(flags["noRoot"]),
        },
        "startedAt": datetime.now(timezone.utc).isoformat(),
        "expiresAt": expires_at_iso,
        "maxLifetimeSec": max_lifetime_sec,
    }
    persisted = dict(state)
    persisted.pop("uiPassword", None)
    write_state(persisted)
    expires_epoch = time.time() + max_lifetime_sec
    if flags["bgChild"]:
        write_bg_status({"status": "running", "pid": os.getpid(), "method": bg_method, "uiPassword": ui_password})
        run_keepalive_loop(info["port"], silent=True, expires_at=expires_epoch)
        return
    print_banner(state)
    sys.stdout.flush()
    if flags["keepalive"]:
        print("[fik] Keepalive active (silent ping every 60s, stops at max session lifetime). Press Ctrl+C to return to shell.")
        sys.stdout.flush()
        run_keepalive_loop(info["port"], silent=False, expires_at=expires_epoch)


def run_keepalive_loop(port: int, silent: bool = False, expires_at: float = 0.0) -> None:
    stopped = False

    def _stop(_sig: int, _frame: Any) -> None:
        nonlocal stopped
        stopped = True

    if silent and hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    while not stopped:
        if expires_at and time.time() >= expires_at:
            return
        for _ in range(60):
            if stopped or (expires_at and time.time() >= expires_at):
                return
            time.sleep(1)
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5):
                pass
        except Exception:
            pass
        if not silent:
            try:
                sys.stdout.write("\0")
                sys.stdout.flush()
            except Exception:
                return


def run_doctor() -> None:
    print(f"fik doctor (v{VERSION}, python {platform.python_version()}, {sys.platform}/{platform.machine()})")
    print("")
    local_bin = str(Path.home() / ".local" / "bin")
    in_path = local_bin in os.environ.get("PATH", "").split(os.pathsep)
    path_msg = 'yes' if in_path else 'no (add export PATH="$HOME/.local/bin:$PATH")'
    print(f"[{'OK' if in_path else 'WARN'}] ~/.local/bin in PATH: {path_msg}")

    test_url = "https://raw.githubusercontent.com/Andijabir/Fik/main/install.sh"
    if shutil.which("curl"):
        v4 = probe_url_status(test_url, 8)
        print(f"[{'OK' if v4.get('ok') else 'FAIL'}] GitHub reachability (curl -4): {'HTTP ' + str(v4['status']) if v4.get('ok') else v4.get('error') or 'HTTP ' + str(v4.get('status'))}")
        try:
            p = subprocess.run(["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--connect-timeout", "5", "--max-time", "8", test_url], capture_output=True, text=True, timeout=10, shell=False)
            code = p.stdout.strip()
            print(f"[{'OK' if code == '200' else 'WARN'}] GitHub reachability (default curl): HTTP {code or 'failed'}")
        except Exception:
            print("[WARN] GitHub reachability (default curl): failed (use curl -4)")
    else:
        print("[WARN] curl not found")

    cf_found = ""
    for candidate in ["cloudflared", str(BIN_DIR / "cloudflared"), str(Path.home() / ".local" / "bin" / "cloudflared"), "/usr/local/bin/cloudflared"]:
        try:
            p = subprocess.run([candidate, "--version"], capture_output=True, text=True, timeout=4, shell=False)
            if p.returncode == 0:
                cf_found = f"{candidate} ({(p.stdout or p.stderr).strip().splitlines()[0]})"
                break
        except Exception:
            pass
    print(f"[{'OK' if cf_found else 'WARN'}] cloudflared: {cf_found or 'not installed yet (downloads on start fik)'}")

    bg_tools = [t for t in ("tmux", "screen", "nohup") if shutil.which(t)]
    print(f"[{'OK' if bg_tools else 'WARN'}] Background tools: {', '.join(bg_tools) if bg_tools else 'none'}")

    has_uapi = os.path.exists("/usr/bin/uapi") or bool(shutil.which("uapi"))
    print(f"[{'OK' if has_uapi else 'INFO'}] cPanel uapi: {'available' if has_uapi else 'not found (non-cPanel host)'}")

    state = read_state()
    if not state:
        print("[INFO] Active session: none")
        return
    srv_live = is_process_alive(state.get("serverPid"))
    print(f"[{'OK' if srv_live else 'FAIL'}] Local server PID {state.get('serverPid')}: {'running' if srv_live else 'stopped'}")
    t_pid = state.get("tunnelPid")
    if t_pid:
        tun_live = is_process_alive(t_pid)
        print(f"[{'OK' if tun_live else 'FAIL'}] Tunnel PID {t_pid}: {'running' if tun_live else 'stopped'}")
    if state.get("backgroundMode"):
        sess = f" ({state['sessionName']})" if state.get("sessionName") else ""
        print(f"[INFO] Background mode: {state['backgroundMode']}{sess}")
    if srv_live:
        lc = probe_url_status(f"http://127.0.0.1:{state['port']}/health", 4)
        print(f"[{'OK' if lc.get('ok') else 'FAIL'}] Local /health: {'HTTP 200' if lc.get('ok') else lc.get('error') or 'HTTP ' + str(lc.get('status'))}")
        if state.get("apiKey"):
            la = probe_url_status(f"http://127.0.0.1:{state['port']}/mcp", 4, str(state["apiKey"]))
            la_msg = "HTTP 200" if la.get("ok") else ('HTTP 401 (key mismatch — run "start fik")' if la.get("status") == 401 else la.get("error") or "HTTP " + str(la.get("status")))
            print(f"[{'OK' if la.get('ok') else 'FAIL'}] Local /mcp auth: {la_msg}")
    t_url = str(state.get("tunnelUrl") or "")
    if t_url.startswith("https://"):
        pc = probe_url_status(f"{t_url}/health", 6)
        print(f"[{'OK' if pc.get('ok') else 'FAIL'}] Public /health: {'HTTP 200' if pc.get('ok') else pc.get('error') or 'HTTP ' + str(pc.get('status'))}")
        if pc.get("ok") and state.get("apiKey"):
            pa = probe_url_status(f"{t_url}/mcp", 6, str(state["apiKey"]))
            pa_msg = "HTTP 200" if pa.get("ok") else ("HTTP 401 (proxy/tunnel rejected Authorization header)" if pa.get("status") == 401 else pa.get("error") or "HTTP " + str(pa.get("status")))
            print(f"[{'OK' if pa.get('ok') else 'FAIL'}] Public /mcp auth: {pa_msg}")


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
    for name in ("fik", "start", "uninstall"):
        link_path = Path("/usr/local/bin") / name
        expected = str(bin_dir / name)
        try:
            if link_path.is_symlink() and os.readlink(str(link_path)) == expected:
                link_path.unlink()
                print(f"[fik] Removed {link_path}")
        except OSError:
            pass
    print("[fik] Uninstalled cleanly.")


def sanitize_log_token(val: Any, max_len: int = 80) -> str:
    cleaned = re.sub(r"[^\x21-\x7e]", "", str(val or ""))[:max_len]
    return cleaned or "-"


def append_audit_log(status: int, duration_ms: int, method: str, pathname: str, detail: str, ip: str, meta: str = "") -> None:
    try:
        ensure_dirs()
        ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        suffix = f" {meta}" if meta else ""
        line = f"{ts} {status} {duration_ms}ms {sanitize_log_token(method, 12)} {sanitize_log_token(pathname, 120)} {sanitize_log_token(detail, 80)} {sanitize_log_token(ip, 64)}{suffix}\n"
        fd = os.open(str(AUDIT_LOG_FILE), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)
    except Exception:
        pass


def clear_audit_logs(rt: dict[str, Any]) -> None:
    with rt["lock"]:
        rt["activity"] = []
    try:
        ensure_dirs()
        fd = os.open(str(AUDIT_LOG_FILE), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.close(fd)
    except Exception:
        pass


def run_logs(flags: dict[str, Any]) -> None:
    targets = {
        "audit": AUDIT_LOG_FILE,
        "server": SERVER_LOG_FILE,
        "tunnel": TUNNEL_LOG_FILE,
        "bg": BG_LOG_FILE,
        "fik": LOG_FILE,
    }
    key = flags.get("logTarget") or "audit"
    file_path = targets.get(key)
    if file_path is None:
        raise ValueError(f"Unknown log target: {key}. Use audit, server, tunnel, bg, or fik.")
    if not file_path.exists():
        print(f"[fik] No {key} log entries yet ({file_path}).")
        return
    content = read_log_tail(file_path, int(flags.get("logLines") or 50))
    if not content:
        print(f"[fik] {key} log is empty ({file_path}).")
        return
    print(content)


def run_update() -> None:
    runtime = os.environ.get("FIK_RUNTIME") or "python"
    install_url = "https://raw.githubusercontent.com/Andijabir/Fik/main/install.sh"
    print(f"[fik] Updating fik (runtime: {runtime})...")
    script = "\n".join([
        "tmp=$(mktemp) || exit 1",
        "trap 'rm -f \"$tmp\"' EXIT",
        "if command -v curl >/dev/null 2>&1; then",
        '  curl -4 -fsSL --show-error --connect-timeout 10 --max-time 60 "$1" -o "$tmp" || curl -fsSL --show-error --connect-timeout 10 --max-time 60 "$1" -o "$tmp"',
        "elif command -v wget >/dev/null 2>&1; then",
        '  wget -qO "$tmp" "$1"',
        "else",
        '  echo "[fik] Error: curl or wget is required to update." >&2',
        "  exit 1",
        "fi",
        'if command -v bash >/dev/null 2>&1; then bash "$tmp"; else sh "$tmp"; fi',
    ])
    env = os.environ.copy()
    env["FIK_RUNTIME"] = runtime
    proc = subprocess.run(["sh", "-c", script, "_", install_url], env=env)
    if proc.returncode != 0:
        raise RuntimeError(f"Update failed (exit code {proc.returncode}).")
    state = read_state()
    if state and is_process_alive(state.get("serverPid")):
        print('[fik] Active session is still running the previous version. Run "start fik" to restart with the updated CLI.')


def print_help() -> None:
    print(f"""fik v{VERSION} (python) - Instant MCP + REST API bridge for your web host
Repo: {REPO_URL}

Usage:
  start fik [options]     Start (or restart with new key & tunnel)
  fik start [options]     Same as "start fik"
  fik restart [options]   Rotate API key and open a fresh tunnel
  fik stop                Stop running server, tunnel, and background session
  fik status [--show-key] Check active server, tunnel, and background status
  fik logs [target] [-n N] Tail audit (default), server, tunnel, bg, or fik log
  fik doctor              Diagnose PATH, curl -4, cloudflared, and auth health
  fik update              Download and install the latest fik release
  uninstall fik           Stop fik and remove CLI files and state
  fik uninstall           Same as "uninstall fik"
  fik version             Print version

Options:
  --background, --bg      Recommended when away from screen. Detaches via tmux,
                          screen, or nohup so fik keeps running even if your
                          terminal closes or times out. (Logs: ~/.fik/bg.log)
  --keepalive             Keeps your current terminal open with a silent ping
                          every 60s to prevent idle logout. Ctrl+C returns to
                          the shell while fik stays running. (Mutually exclusive
                          with --background.)
  --no-shell              Allows file edits, search, logs, and cPanel UAPI, but
                          blocks arbitrary shell commands (shell_exec).
  --no-sudo               Block sudo, su, doas, pkexec, and visudo (default: on).
  --allow-sudo            Explicitly disable --no-sudo at startup.
  --no-root               Drop OS privileges to nobody when running as root and
                          block system paths/commands (default: on).
  --allow-root            Explicitly disable --no-root at startup.
  --read-only             Inspect-only mode (default when running as root).
  --allow-write           Explicitly disable default --read-only when running as root.
  --max-lifetime <mins>   Maximum session lifetime in minutes (1-1440, default 240).
  --port <number>         Bind local server to a fixed port on 127.0.0.1
                          (defaults to an auto-assigned free port).
  --home <dir>            Confine file tools to <dir> (default: $HOME).
  --no-tunnel             Run locally on 127.0.0.1 without opening a public
                          Cloudflare Tunnel (useful for local testing).

Tip: Closing your terminal without stopping fik?
  Use "start fik --background" so it survives terminal disconnects.
  Check status anytime with "fik status" and stop it with "fik stop".""")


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
    elif cmd == "doctor":
        run_doctor()
    elif cmd == "logs":
        run_logs(flags)
    elif cmd == "update":
        run_update()
    elif cmd == "status":
        state = read_state()
        if not state or not is_process_alive(state.get("serverPid")):
            print('[fik] Not running. Run "start fik" to spin up a new API + MCP tunnel.')
            sys.exit(1)
        t_pid = state.get("tunnelPid")
        t_status = "active" if is_process_alive(t_pid) else ('down (run "start fik" to renew)' if t_pid else "local-only")
        print(f"[fik] Running (mode: {state['mode']}, root: {state['home']})")
        print(f"      Web UI:  {state.get('uiUrl') or state['tunnelUrl'] + '/'}")
        print(f"      MCP URL: {state['mcpUrl']}")
        print(f"      API URL: {state['apiUrl']}")
        print(f"      Tunnel:  {t_status}")
        if state.get("backgroundMode"):
            sess = f": {state['sessionName']}" if state.get("sessionName") else ""
            print(f"      Session: background ({state['backgroundMode']}{sess})")
        print(f"      Started: {state['startedAt']}")
        if state.get("expiresAt"):
            print(f"      Expires: {state['expiresAt']}")
        print(f"      API Key: {state['apiKey']}" if flags["showKey"] else "      API Key: (hidden — pass --show-key to display)")
    else:
        try:
            run_start(flags)
        except Exception as exc:
            if flags["bgChild"]:
                write_bg_status({"status": "error", "pid": os.getpid(), "error": str(exc)})
            raise


if __name__ == "__main__":
    try:
        main()
    except Exception as err:
        print(f"[fik] Error: {err}", file=sys.stderr)
        sys.exit(1)
