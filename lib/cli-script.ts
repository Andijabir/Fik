import { FIK_RAW_BASE, FIK_REPO_URL, FIK_VERSION, sanitizeOrigin } from './fik-spec';

export function buildFikCliScript(): string {
  return `#!/usr/bin/env node
// fik v${FIK_VERSION} - Zero-dependency MCP + REST API host bridge over Cloudflare Quick Tunnel.
// Requires Node.js 18+. Designed for cPanel, Plesk, DirectAdmin, and standard Linux/macOS shells.

import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, spawnSync, execFile } from 'node:child_process';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const execFileAsync = promisify(execFile);

const VERSION = '${FIK_VERSION}';
const FIK_DIR = path.join(os.homedir(), '.fik');
const BIN_DIR = path.join(FIK_DIR, 'bin');
const STATE_FILE = path.join(FIK_DIR, 'state.json');
const LOG_FILE = path.join(FIK_DIR, 'fik.log');
const SERVER_LOG_FILE = path.join(FIK_DIR, 'server.log');
const TUNNEL_LOG_FILE = path.join(FIK_DIR, 'tunnel.log');
const BG_LOG_FILE = path.join(FIK_DIR, 'bg.log');
const AUDIT_LOG_FILE = path.join(FIK_DIR, 'audit.log');
const BG_STATUS_FILE = path.join(FIK_DIR, 'bg-status.json');
const BG_SESSION_NAME = 'fik-session';
const KA_SESSION_NAME = 'fik-keepalive';
const MAX_BODY_BYTES = 1024 * 1024;
const MAX_READ_BYTES = 512 * 1024;
const MAX_SHELL_OUTPUT = 128 * 1024;
const MAX_SEARCH_FILES = 2000;
const MAX_ACTIVITY_LOGS = 200;
const UI_SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const UI_MIN_PASSWORD_LEN = 6;
const UI_STARTUP_CODE_TTL_MS = 5 * 60 * 1000;
const UI_LOCKOUT_THRESHOLD = 5;
const UI_LOCKOUT_RESET_WINDOW_MS = 15 * 60 * 1000;
const DEFAULT_MAX_LIFETIME_MIN = 240;
const MAX_LIFETIME_LIMIT_MIN = 1440;
const NO_SUDO_RE = /(?:^|[;&|(\\n\\\`]\\s*)(sudo|su|doas|pkexec|visudo)(?=\\s|$|[;&|)])/i;
const NO_ROOT_CMD_RE = /(?:^|[;&|(\\n\\\`]\\s*)(chown|useradd|usermod|userdel|groupadd|passwd|mount|umount|systemctl|service|iptables|ufw|apt|apt-get|yum|dnf|apk|pacman|reboot|shutdown|poweroff|mkfs(?:\\.[a-z0-9]+)?|fdisk)(?=\\s|$|[;&|)])/i;
const NO_ROOT_SYS_PATH_RE = /(?:\\s|^)(\\/etc|\\/boot|\\/sbin|\\/proc|\\/sys|\\/dev\\/(?:sd|nvme|vd|hd))(?:\\/|\\s|$)/i;
const NO_ROOT_RM_ROOT_RE = /(rm\\s+[^\\n]*\\s+\\/(?:\\s|$|\\*))/i;
const SAFE_SYSINFO_TARGET_RE = /\\/(?:etc\\/os-release|proc\\/(?:meminfo|cpuinfo|version|uptime|loadavg))(?=\\s|$|[;&|)])/gi;
const SAFE_SYSINFO_WRITE_RE = /(?:>\\s*\\/(?:etc\\/os-release|proc\\/(?:meminfo|cpuinfo|version|uptime|loadavg)))|(?:(?:^|[;&|(\\n\\\`]\\s*)(?:tee|rm|mv|cp|chmod|chown|truncate|dd|ln|sed\\s+-i)\\b[^;&|\\n]*\\/(?:etc\\/os-release|proc\\/(?:meminfo|cpuinfo|version|uptime|loadavg)))/i;
const SAFE_SYSTEMCTL_VERSION_RE = /(?:^|[;&|(\\n\\\`]\\s*)systemctl\\s+--version(?=\\s|$|[;&|)])/gi;
const SKIP_SEARCH_DIRS = new Set(['node_modules', '.git', '.hg', '.svn']);

function isRunningAsRoot() {
  return typeof process.geteuid === 'function' && process.geteuid() === 0;
}

function getEffectiveUser(config) {
  if (isRunningAsRoot()) {
    return config && config.noRoot ? 'nobody' : 'root';
  }
  try {
    const info = os.userInfo();
    if (info && info.username) return info.username;
  } catch {
    // Fall back to numeric uid
  }
  return typeof process.getuid === 'function' ? String(process.getuid()) : 'unknown';
}

function isWorldAccessibleDir(dirPath) {
  try {
    const st = fs.statSync(dirPath);
    return st.isDirectory() && (st.mode & 0o005) === 0o005;
  } catch {
    return false;
  }
}

function isDirWritableByIds(dirPath, uid, gid) {
  try {
    const st = fs.statSync(dirPath);
    if (!st.isDirectory()) return false;
    const mode = st.mode & 0o777;
    if (st.uid === uid && (mode & 0o300) === 0o300) return true;
    if (st.gid === gid && (mode & 0o030) === 0o030) return true;
    return (mode & 0o003) === 0o003;
  } catch {
    return false;
  }
}

function isHostRootWritable(config) {
  if (!config || !config.home) return false;
  if (isRunningAsRoot() && config.noRoot) {
    const drop = resolveUnprivilegedIds();
    return isDirWritableByIds(config.home, drop.uid, drop.gid);
  }
  try {
    fs.accessSync(config.home, fs.constants.W_OK | fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function ensureWritableWorkspace(drop) {
  const preferred = '/tmp/fik-workspace';
  try {
    if (fs.existsSync(preferred)) {
      const lst = fs.lstatSync(preferred);
      if (!lst.isSymbolicLink() && lst.isDirectory() && (lst.uid === 0 || lst.uid === drop.uid)) {
        fs.chownSync(preferred, drop.uid, drop.gid);
        fs.chmodSync(preferred, 0o700);
        return preferred;
      }
    } else {
      fs.mkdirSync(preferred, { mode: 0o700 });
      fs.chownSync(preferred, drop.uid, drop.gid);
      fs.chmodSync(preferred, 0o700);
      return preferred;
    }
  } catch {
    // Fall back to a unique directory below /tmp
  }
  try {
    const uniqueDir = fs.mkdtempSync('/tmp/fik-workspace-');
    fs.chownSync(uniqueDir, drop.uid, drop.gid);
    fs.chmodSync(uniqueDir, 0o700);
    return uniqueDir;
  } catch {
    return '';
  }
}

function resolveDefaultHostRoot(noRoot, readOnly) {
  const homedir = os.homedir();
  if (isRunningAsRoot() && noRoot && path.resolve(homedir) === '/root') {
    const cwd = path.resolve(process.cwd());
    let candidate = '';
    if (cwd !== '/' && cwd !== '/root' && !cwd.startsWith('/root/') && isWorldAccessibleDir(cwd)) {
      candidate = cwd;
    } else if (isWorldAccessibleDir('/content')) {
      candidate = '/content';
    } else if (isWorldAccessibleDir('/tmp')) {
      candidate = '/tmp';
    }
    if (!readOnly) {
      const drop = resolveUnprivilegedIds();
      if (!candidate || candidate === '/tmp' || !isDirWritableByIds(candidate, drop.uid, drop.gid)) {
        const ws = ensureWritableWorkspace(drop);
        if (ws) return ws;
      }
    }
    if (candidate) return candidate;
  }
  return homedir;
}

function resolveUnprivilegedIds() {
  try {
    const passwd = fs.readFileSync('/etc/passwd', 'utf8');
    for (const line of passwd.split(/\\r?\\n/)) {
      const parts = line.split(':');
      if (parts[0] === 'nobody' && parts.length >= 6) {
        const uid = Number(parts[2]);
        const gid = Number(parts[3]);
        if (Number.isInteger(uid) && uid > 0 && Number.isInteger(gid) && gid > 0) {
          return { user: 'nobody', uid, gid, home: parts[5] || '/nonexistent' };
        }
      }
    }
  } catch {
    // Fall back to standard nobody numeric IDs
  }
  return { user: 'nobody', uid: 65534, gid: 65534, home: '/nonexistent' };
}

function buildSafeChildEnv(config, drop) {
  const pathVal = process.env.PATH || '/usr/local/bin:/usr/bin:/bin';
  if (drop) {
    return {
      PATH: pathVal,
      HOME: drop.home,
      USER: drop.user,
      LOGNAME: drop.user,
      LANG: process.env.LANG || 'C.UTF-8',
    };
  }
  const env = { ...process.env, HOME: config.home };
  delete env.FIK_API_KEY;
  delete env.FIK_UI_PASSWORD;
  return env;
}

function getDropIdsIfNeeded(config) {
  return isRunningAsRoot() && config.noRoot ? resolveUnprivilegedIds() : null;
}

function parseMaxLifetimeMs(flags) {
  const envSec = Number(process.env.FIK_MAX_LIFETIME_SEC || '');
  if (Number.isFinite(envSec) && envSec > 0 && envSec <= MAX_LIFETIME_LIMIT_MIN * 60) {
    return Math.floor(envSec * 1000);
  }
  const mins = Number(flags && flags.maxLifetimeMin) || DEFAULT_MAX_LIFETIME_MIN;
  return Math.min(Math.max(Math.floor(mins), 1), MAX_LIFETIME_LIMIT_MIN) * 60 * 1000;
}

function parseStartupCodeTtlMs() {
  const envSec = Number(process.env.FIK_STARTUP_CODE_TTL_SEC || '');
  if (Number.isFinite(envSec) && envSec > 0 && envSec <= 3600) {
    return Math.floor(envSec * 1000);
  }
  return UI_STARTUP_CODE_TTL_MS;
}

const FS_WORKER_CODE = [
  "const fs = require('node:fs');",
  "const path = require('node:path');",
  "const req = JSON.parse(fs.readFileSync(0, 'utf8'));",
  "const SKIP = new Set(['node_modules', '.git', '.hg', '.svn']);",
  "function confine(rootDir, rel) {",
  "  const realRoot = fs.realpathSync(rootDir);",
  "  const candidate = path.resolve(realRoot, rel || '.');",
  "  const sep = path.sep;",
  "  if (candidate !== realRoot && !candidate.startsWith(realRoot + sep)) throw new Error('Path escapes the configured host root directory (' + realRoot + '). Pass --home <dir> to change it.');",
  "  let probe = candidate;",
  "  while (true) {",
  "    try { fs.lstatSync(probe); break; } catch { const parent = path.dirname(probe); if (parent === probe) break; probe = parent; }",
  "  }",
  "  let probeExists = false; try { fs.lstatSync(probe); probeExists = true; } catch {}",
  "  if (probeExists) {",
  "    let realProbe;",
  "    try { realProbe = fs.realpathSync(probe); } catch { throw new Error('Symlink target cannot be verified inside the configured host root directory (' + realRoot + ').'); }",
  "    if (realProbe !== realRoot && !realProbe.startsWith(realRoot + sep)) throw new Error('Symlink escapes the configured host root directory (' + realRoot + '). Pass --home <dir> to change it.');",
  "  }",
  "  return { realRoot, target: candidate };",
  "}",
  "function run() {",
  "  const { op, home, args, limits } = req;",
  "  if (op === 'fs_list') {",
  "    const { realRoot, target } = confine(home, args.path || '.');",
  "    if (!fs.statSync(target).isDirectory()) throw new Error('Target path is not a directory.');",
  "    const entries = fs.readdirSync(target, { withFileTypes: true }).map((e) => {",
  "      let size = 0, mtime = null;",
  "      try { const s = fs.lstatSync(path.join(target, e.name)); size = s.size; mtime = s.mtime.toISOString(); } catch {}",
  "      return { name: e.name, type: e.isDirectory() ? 'dir' : e.isSymbolicLink() ? 'symlink' : 'file', size, mtime };",
  "    });",
  "    return { path: path.relative(realRoot, target) || '.', entries };",
  "  }",
  "  if (op === 'fs_read') {",
  "    const { realRoot, target } = confine(home, args.path);",
  "    const st = fs.statSync(target);",
  "    if (!st.isFile()) throw new Error('Target path is not a regular file.');",
  "    if (st.size > limits.maxReadBytes) throw new Error('File exceeds read limit.');",
  "    return { path: path.relative(realRoot, target), size: st.size, content: fs.readFileSync(target, 'utf8') };",
  "  }",
  "  if (op === 'fs_write') {",
  "    const { realRoot, target } = confine(home, args.path);",
  "    fs.mkdirSync(path.dirname(target), { recursive: true });",
  "    fs.writeFileSync(target, args.content, 'utf8');",
  "    return { ok: true, path: path.relative(realRoot, target), bytesWritten: Buffer.byteLength(args.content, 'utf8') };",
  "  }",
  "  if (op === 'fs_patch') {",
  "    const { realRoot, target } = confine(home, args.path);",
  "    const st = fs.statSync(target);",
  "    if (!st.isFile()) throw new Error('Target path is not a regular file.');",
  "    if (st.size > limits.maxBodyBytes) throw new Error('File exceeds 1 MB patch limit.');",
  "    const orig = fs.readFileSync(target, 'utf8');",
  "    const parts = orig.split(args.search);",
  "    const count = parts.length - 1;",
  "    if (count === 0) throw new Error('Search text was not found in target file.');",
  "    if (count > 1 && !args.replaceAll) throw new Error('Search text matched multiple times.');",
  "    const updated = args.replaceAll ? parts.join(args.replace) : orig.replace(args.search, () => args.replace);",
  "    if (Buffer.byteLength(updated, 'utf8') > limits.maxBodyBytes) throw new Error('Patched file exceeds 1 MB size limit.');",
  "    fs.writeFileSync(target, updated, 'utf8');",
  "    return { ok: true, path: path.relative(realRoot, target), replacements: args.replaceAll ? count : 1 };",
  "  }",
  "  if (op === 'fs_delete') {",
  "    const { realRoot, target } = confine(home, args.path);",
  "    if (target === realRoot) throw new Error('Refusing to delete the configured host root directory.');",
  "    fs.lstatSync(target);",
  "    fs.rmSync(target, { recursive: Boolean(args.recursive), force: false });",
  "    return { ok: true, deleted: path.relative(realRoot, target) };",
  "  }",
  "  if (op === 'fs_search') {",
  "    const needle = String(args.query || '').toLowerCase();",
  "    const limit = Math.min(Math.max(Number(args.maxResults) || 50, 1), 200);",
  "    const { realRoot, target } = confine(home, args.path || '.');",
  "    if (!fs.statSync(target).isDirectory()) throw new Error('Search target path is not a directory.');",
  "    const matches = []; let scanned = 0; let truncated = false; const stack = [target];",
  "    while (stack.length > 0 && matches.length < limit && scanned < limits.maxSearchFiles) {",
  "      const dir = stack.pop(); let entries = [];",
  "      try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }",
  "      for (const e of entries) {",
  "        if (matches.length >= limit || scanned >= limits.maxSearchFiles) { truncated = true; break; }",
  "        if (e.isSymbolicLink()) continue;",
  "        const full = path.join(dir, e.name);",
  "        if (e.isDirectory()) { if (!SKIP.has(e.name)) stack.push(full); continue; }",
  "        if (!e.isFile()) continue;",
  "        scanned += 1; const nameHit = e.name.toLowerCase().includes(needle); let hit = null;",
  "        if (args.searchContent) {",
  "          try { const st = fs.statSync(full); if (st.size <= limits.maxReadBytes) { const buf = fs.readFileSync(full); if (!buf.subarray(0, 1024).includes(0)) { const ls = buf.toString('utf8').split(/\\\\r?\\\\n/); for (let i = 0; i < ls.length; i++) { if (ls[i].toLowerCase().includes(needle)) { hit = { line: i + 1, snippet: ls[i].slice(0, 200) }; break; } } } } } catch {}",
  "        }",
  "        if (nameHit || hit) matches.push({ path: path.relative(realRoot, full), matchType: nameHit && hit ? 'both' : nameHit ? 'name' : 'content', ...(hit || {}) });",
  "      }",
  "    }",
  "    if (stack.length > 0 && scanned >= limits.maxSearchFiles) truncated = true;",
  "    return { query: args.query, path: path.relative(realRoot, target) || '.', contentSearch: Boolean(args.searchContent), matches, scanned, truncated };",
  "  }",
  "  if (op === 'log_tail') {",
  "    const count = Math.min(Math.max(Number(args.lines) || 50, 1), 500);",
  "    const { realRoot, target } = confine(home, args.path);",
  "    const st = fs.statSync(target);",
  "    if (!st.isFile()) throw new Error('Target path is not a regular file.');",
  "    const maxChunk = 256 * 1024; const start = Math.max(0, st.size - maxChunk); const len = st.size - start;",
  "    const buf = Buffer.alloc(len); const fd = fs.openSync(target, 'r');",
  "    try { fs.readSync(fd, buf, 0, len, start); } finally { fs.closeSync(fd); }",
  "    const ls = buf.toString('utf8').split(/\\\\r?\\\\n/); if (ls.length > 0 && ls[ls.length - 1] === '') ls.pop();",
  "    return { source: path.relative(realRoot, target), lines: count, exists: true, content: ls.slice(-count).join('\\\\n') };",
  "  }",
  "  throw new Error('Unknown worker op: ' + op);",
  "}",
  "try { process.stdout.write(JSON.stringify({ ok: true, result: run() })); }",
  "catch (e) { const msg = e && e.message ? e.message : String(e); const extra = (e && (e.code === 'EACCES' || e.code === 'EPERM')) ? ' (host root: ' + req.home + ', effective user: nobody; pass --home <dir> to change it or disable no-root)' : ''; process.stdout.write(JSON.stringify({ ok: false, error: msg + extra })); }"
].join('\\n');

function runFsOpAsDropped(config, op, args) {
  const drop = resolveUnprivilegedIds();
  const res = spawnSync(process.execPath, ['-e', FS_WORKER_CODE], {
    input: JSON.stringify({
      op,
      home: config.home,
      args,
      limits: {
        maxBodyBytes: MAX_BODY_BYTES,
        maxReadBytes: MAX_READ_BYTES,
        maxSearchFiles: MAX_SEARCH_FILES,
      },
    }),
    uid: drop.uid,
    gid: drop.gid,
    env: buildSafeChildEnv(config, drop),
    encoding: 'utf8',
    timeout: 15000,
    maxBuffer: 4 * 1024 * 1024,
  });
  if (res.error) throw new Error(\`Dropped-privilege worker failed: \${res.error.message}\`);
  let parsed = null;
  try {
    parsed = JSON.parse(res.stdout || '');
  } catch {
    throw new Error(\`Dropped-privilege worker returned invalid output: \${(res.stderr || '').trim().slice(0, 200)}\`);
  }
  if (!parsed || !parsed.ok) {
    throw new Error((parsed && parsed.error) || 'Operation denied under dropped privileges (noRoot).');
  }
  return parsed.result;
}

function ensureDirs() {
  fs.mkdirSync(FIK_DIR, { recursive: true, mode: 0o700 });
  fs.mkdirSync(BIN_DIR, { recursive: true, mode: 0o700 });
}

function readState() {
  try {
    return JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
  } catch {
    return null;
  }
}

function writeState(state) {
  ensureDirs();
  fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2), { mode: 0o600 });
  try {
    fs.chmodSync(STATE_FILE, 0o600);
  } catch {
    // Ignore on filesystems that disallow chmod
  }
}

function isProcessAlive(pid) {
  if (!pid || typeof pid !== 'number') return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function killPid(pid) {
  if (!isProcessAlive(pid)) return;
  try {
    process.kill(pid, 'SIGTERM');
  } catch {
    return;
  }
  const deadline = Date.now() + 2000;
  while (Date.now() < deadline && isProcessAlive(pid)) {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
  }
  if (isProcessAlive(pid)) {
    try {
      process.kill(pid, 'SIGKILL');
    } catch {
      // Process already exited
    }
  }
}

function stopBackgroundSession(state) {
  if (!state || !state.backgroundMode) return;
  const session = state.sessionName || BG_SESSION_NAME;
  if (state.backgroundMode === 'tmux') {
    try {
      spawn('tmux', ['kill-session', '-t', session], { stdio: 'ignore' }).on('error', () => {});
    } catch {}
  } else if (state.backgroundMode === 'screen') {
    try {
      spawn('screen', ['-S', session, '-X', 'quit'], { stdio: 'ignore' }).on('error', () => {});
    } catch {}
  }
}

function stopExistingSession() {
  const state = readState();
  if (!state) return false;
  const hadLive =
    isProcessAlive(state.tunnelPid) ||
    isProcessAlive(state.serverPid) ||
    isProcessAlive(state.workerPid);
  killPid(state.workerPid);
  killPid(state.keepalivePid);
  killPid(state.tunnelPid);
  killPid(state.serverPid);
  stopBackgroundSession(state);
  try { spawn('tmux', ['kill-session', '-t', KA_SESSION_NAME], { stdio: 'ignore' }).on('error', () => {}); } catch {}
  try { spawn('screen', ['-S', KA_SESSION_NAME, '-X', 'quit'], { stdio: 'ignore' }).on('error', () => {}); } catch {}
  try {
    fs.unlinkSync(STATE_FILE);
  } catch {
    // Already removed
  }
  try {
    fs.unlinkSync(BG_STATUS_FILE);
  } catch {
    // Already removed
  }
  return hadLive;
}

function parseArgs(argv) {
  const args = argv.slice(2);
  let command = 'start';
  const flags = {
    readOnly: isRunningAsRoot(),
    noShell: false,
    noSudo: true,
    noRoot: true,
    explicitReadOnly: false,
    explicitNoSudo: false,
    explicitNoRoot: false,
    maxLifetimeMin: DEFAULT_MAX_LIFETIME_MIN,
    noTunnel: false,
    keepalive: false,
    background: false,
    bgChild: false,
    showKey: false,
    port: 0,
    home: os.homedir(),
    explicitHome: false,
    daemon: false,
    key: '',
    logTarget: 'audit',
    logLines: 50,
  };

  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === 'start' || token === 'stop' || token === 'status' || token === 'restart' || token === 'doctor' || token === 'logs' || token === 'update' || token === 'uninstall' || token === 'help' || token === 'serve' || token === 'version') {
      command = token;
      continue;
    }
    if (command === 'logs' && (token === 'audit' || token === 'server' || token === 'tunnel' || token === 'bg' || token === 'fik')) {
      flags.logTarget = token;
      continue;
    }
    if (token === 'fik') {
      continue;
    }
    if (token === '--read-only') { flags.readOnly = true; flags.explicitReadOnly = true; }
    else if (token === '--allow-write') { if (!flags.explicitReadOnly) flags.readOnly = false; }
    else if (token === '--no-shell') flags.noShell = true;
    else if (token === '--no-sudo') { flags.noSudo = true; flags.explicitNoSudo = true; }
    else if (token === '--allow-sudo') { if (!flags.explicitNoSudo) flags.noSudo = false; }
    else if (token === '--no-root') { flags.noRoot = true; flags.explicitNoRoot = true; }
    else if (token === '--allow-root') { if (!flags.explicitNoRoot) flags.noRoot = false; }
    else if (token === '--no-tunnel') flags.noTunnel = true;
    else if (token === '--keepalive') flags.keepalive = true;
    else if (token === '--background' || token === '--bg') flags.background = true;
    else if (token === '--bg-child') flags.bgChild = true;
    else if (token === '--show-key') flags.showKey = true;
    else if (token === '--daemon') flags.daemon = true;
    else if (token === '--max-lifetime' && args[i + 1]) {
      const m = Number(args[++i]);
      if (!Number.isInteger(m) || m < 1 || m > MAX_LIFETIME_LIMIT_MIN) {
        throw new Error(\`Invalid --max-lifetime value. Use 1-\${MAX_LIFETIME_LIMIT_MIN} minutes.\`);
      }
      flags.maxLifetimeMin = m;
    } else if ((token === '-n' || token === '--lines') && args[i + 1]) {
      const n = Number(args[++i]);
      if (!Number.isInteger(n) || n < 1 || n > 500) {
        throw new Error('Invalid --lines value. Use 1-500.');
      }
      flags.logLines = n;
    } else if (token === '--port' && args[i + 1]) {
      const p = Number(args[++i]);
      if (!Number.isInteger(p) || p < 0 || p > 65535) {
        throw new Error('Invalid --port value. Use 0-65535.');
      }
      flags.port = p;
    } else if (token === '--home' && args[i + 1]) {
      flags.home = path.resolve(args[++i]);
      flags.explicitHome = true;
    } else if (token === '--key' && args[i + 1]) {
      flags.key = args[++i];
    } else if (token === '-h' || token === '--help') {
      command = 'help';
    } else if (token === '-v' || token === '--version') {
      command = 'version';
    } else {
      throw new Error(\`Unknown argument: \${token}. Run "fik help" for usage.\`);
    }
  }

  if (!flags.explicitHome && (command === 'start' || command === 'restart' || command === 'serve')) {
    flags.home = resolveDefaultHostRoot(flags.noRoot, flags.readOnly);
  }

  return { command, flags };
}

function sha256(str) {
  return crypto.createHash('sha256').update(String(str), 'utf8').digest();
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(String(str), 'utf8').digest('hex');
}

function generateApiKey() {
  return \`fik_\${crypto.randomBytes(18).toString('hex')}\`;
}

function generateUiPassword() {
  return String(crypto.randomInt(0, 1000000)).padStart(6, '0');
}

function hashUiPassword(salt, password) {
  return sha256Hex(\`\${salt}:\${String(password)}\`);
}

function verifyUiPassword(runtime, candidate) {
  if (typeof candidate !== 'string' || !candidate) return false;
  const actual = hashUiPassword(runtime.uiSalt, candidate);
  return crypto.timingSafeEqual(sha256(actual), sha256(runtime.uiPassHash));
}

function parseCookies(req) {
  const raw = req.headers['cookie'] || '';
  const out = {};
  if (typeof raw !== 'string') return out;
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    out[k] = v;
  }
  return out;
}

function isHttpsRequest(req) {
  const xfp = String(req.headers['x-forwarded-proto'] || '').toLowerCase();
  if (xfp.includes('https')) return true;
  const cfv = String(req.headers['cf-visitor'] || '').toLowerCase();
  return cfv.includes('https');
}

function getUiSession(req, runtime) {
  const cookies = parseCookies(req);
  const token = cookies['fik_ui'] || '';
  if (!token) return null;
  const sess = runtime.uiSessions.get(token);
  if (!sess) return null;
  if (Date.now() > sess.expiresAt) {
    runtime.uiSessions.delete(token);
    return null;
  }
  return { token, ...sess };
}

function checkGlobalLockout(runtime) {
  const now = Date.now();
  if (runtime.lockUntil && now < runtime.lockUntil) {
    return Math.max(1, Math.ceil((runtime.lockUntil - now) / 1000));
  }
  if (runtime.lastFailAt && now - runtime.lastFailAt > UI_LOCKOUT_RESET_WINDOW_MS) {
    runtime.failCount = 0;
    runtime.lockUntil = 0;
  }
  return 0;
}

function recordGlobalAuthFailure(runtime) {
  const now = Date.now();
  if (runtime.lastFailAt && now - runtime.lastFailAt > UI_LOCKOUT_RESET_WINDOW_MS && now >= (runtime.lockUntil || 0)) {
    runtime.failCount = 0;
  }
  runtime.failCount = (runtime.failCount || 0) + 1;
  runtime.lastFailAt = now;
  if (runtime.failCount >= 15) {
    runtime.lockUntil = now + 900 * 1000;
  } else if (runtime.failCount >= 10) {
    runtime.lockUntil = now + 300 * 1000;
  } else if (runtime.failCount >= UI_LOCKOUT_THRESHOLD) {
    runtime.lockUntil = now + 60 * 1000;
  }
}

function resetGlobalAuthFailures(runtime) {
  runtime.failCount = 0;
  runtime.lockUntil = 0;
  runtime.lastFailAt = 0;
}

function currentModeLabel(config) {
  if (config.readOnly) return 'read-only';
  if (config.noShell) return 'no-shell';
  const extras = [];
  if (config.noSudo) extras.push('no-sudo');
  if (config.noRoot) extras.push('no-root');
  return extras.length ? \`full (\${extras.join(', ')})\` : 'full';
}

function checkShellPolicy(config, command) {
  if (config.noSudo) {
    const sudoMatch = NO_SUDO_RE.exec(command);
    if (sudoMatch) {
      return \`Command blocked by no-sudo policy (matched command: \${sudoMatch[1]}).\`;
    }
  }
  if (config.noRoot) {
    let sanitized = command.replace(SAFE_SYSTEMCTL_VERSION_RE, (m) => m.replace(/systemctl\\s+--version/i, 'true'));
    if (SAFE_SYSINFO_WRITE_RE.test(command)) {
      return 'Command blocked by no-root policy (matched write to protected system path).';
    }
    sanitized = sanitized.replace(SAFE_SYSINFO_TARGET_RE, '__SAFE_SYSINFO__');
    const cmdMatch = NO_ROOT_CMD_RE.exec(sanitized);
    if (cmdMatch) {
      return \`Command blocked by no-root policy (matched command: \${cmdMatch[1]}).\`;
    }
    const pathMatch = NO_ROOT_SYS_PATH_RE.exec(sanitized);
    if (pathMatch) {
      return \`Command blocked by no-root policy (matched path: \${pathMatch[1]}).\`;
    }
    if (NO_ROOT_RM_ROOT_RE.test(sanitized)) {
      return 'Command blocked by no-root policy (matched pattern: rm /).';
    }
    const homeNorm = path.resolve(config.home || os.homedir());
    if (homeNorm !== '/root' && !homeNorm.startsWith('/root/') && /(?:^|\\s)\\/root(?:\\/|\\s|$)/.test(sanitized)) {
      return \`Command blocked by no-root policy (matched path: /root outside host root \${homeNorm}).\`;
    }
  }
  return '';
}

function verifyBearer(req, expectedKey) {
  const auth = req.headers['authorization'] || '';
  const altKey = req.headers['x-api-key'] || '';
  let candidate = '';
  if (typeof auth === 'string' && auth.toLowerCase().startsWith('bearer ')) {
    candidate = auth.slice(7).trim();
  } else if (typeof altKey === 'string') {
    candidate = altKey.trim();
  }
  if (!candidate) return false;
  return crypto.timingSafeEqual(sha256(candidate), sha256(expectedKey));
}

function resolveConfinedPath(rootDir, userPath = '.') {
  const realRoot = fs.realpathSync(rootDir);
  const rel = typeof userPath === 'string' && userPath.length > 0 ? userPath : '.';
  const candidate = path.resolve(realRoot, rel);

  if (candidate !== realRoot && !candidate.startsWith(realRoot + path.sep)) {
    throw new Error(\`Path escapes the configured host root directory (\${realRoot}). Pass --home <dir> to change it.\`);
  }

  // Verify symlinks for existing paths or nearest existing parent directory (including dangling symlinks)
  let probe = candidate;
  const entryExists = (p) => {
    try {
      fs.lstatSync(p);
      return true;
    } catch {
      return false;
    }
  };
  while (!entryExists(probe)) {
    const parent = path.dirname(probe);
    if (parent === probe) break;
    probe = parent;
  }
  if (entryExists(probe)) {
    let realProbe;
    try {
      realProbe = fs.realpathSync(probe);
    } catch {
      throw new Error(\`Symlink target cannot be verified inside the configured host root directory (\${realRoot}). Pass --home <dir> to change it.\`);
    }
    if (realProbe !== realRoot && !realProbe.startsWith(realRoot + path.sep)) {
      throw new Error(\`Symlink escapes the configured host root directory (\${realRoot}). Pass --home <dir> to change it.\`);
    }
  }

  return { realRoot, target: candidate };
}

async function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        req.destroy();
        reject(new Error('Request body exceeds 1 MB limit.'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw.trim()) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          reject(new Error('JSON body must be an object.'));
          return;
        }
        resolve(parsed);
      } catch {
        reject(new Error('Invalid JSON request body.'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, data) {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function getToolDefinitions(config) {
  const tools = [
    {
      name: 'host_info',
      description: 'Return OS, hostname, Node version, root directory, disk usage, and active permission mode.',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    },
    {
      name: 'log_tail',
      description: 'Read the last N lines (default 50, max 500) of a confined file or shortcut (fik, tunnel, server).',
      inputSchema: {
        type: 'object',
        properties: {
          path: { type: 'string', description: 'Shortcut ("fik", "tunnel", "server") or relative file path' },
          lines: { type: 'number', description: 'Number of trailing lines (default 50, max 500)' },
        },
        additionalProperties: false,
      },
    },
    {
      name: 'proc_list',
      description: 'List running processes owned by the current host user (ps -u).',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    },
    {
      name: 'cron_list',
      description: 'List crontab entries for the current host user (crontab -l).',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    },
    {
      name: 'fs_list',
      description: 'List files and directories inside the confined host root.',
      inputSchema: {
        type: 'object',
        properties: {
          path: { type: 'string', description: 'Relative path from host root (defaults to ".")' },
        },
        additionalProperties: false,
      },
    },
    {
      name: 'fs_search',
      description: 'Search filenames and optional text content inside the confined host root.',
      inputSchema: {
        type: 'object',
        properties: {
          query: { type: 'string', description: 'Substring to match against names or file contents' },
          path: { type: 'string', description: 'Relative directory to search (defaults to ".")' },
          content: { type: 'boolean', description: 'Also search inside text files (default false)' },
          maxResults: { type: 'number', description: 'Max matches to return (default 50, max 200)' },
        },
        required: ['query'],
        additionalProperties: false,
      },
    },
    {
      name: 'fs_read',
      description: 'Read a UTF-8 file inside the confined host root (capped at 512 KB).',
      inputSchema: {
        type: 'object',
        properties: {
          path: { type: 'string', description: 'Relative file path from host root' },
        },
        required: ['path'],
        additionalProperties: false,
      },
    },
  ];

  if (!config.readOnly) {
    tools.push(
      {
        name: 'fs_write',
        description: 'Create or overwrite a UTF-8 file inside the confined host root (creates missing parent directories automatically).',
        inputSchema: {
          type: 'object',
          properties: {
            path: { type: 'string', description: 'Relative file path from host root' },
            content: { type: 'string', description: 'UTF-8 content to write' },
          },
          required: ['path', 'content'],
          additionalProperties: false,
        },
      },
      {
        name: 'fs_patch',
        description: 'Apply an exact find-and-replace edit in a confined UTF-8 file.',
        inputSchema: {
          type: 'object',
          properties: {
            path: { type: 'string', description: 'Relative file path from host root' },
            search: { type: 'string', description: 'Exact text to find' },
            replace: { type: 'string', description: 'Replacement text' },
            replaceAll: { type: 'boolean', description: 'Replace every match instead of requiring a unique match' },
          },
          required: ['path', 'search', 'replace'],
          additionalProperties: false,
        },
      },
      {
        name: 'fs_delete',
        description: 'Delete a file or directory inside the confined host root.',
        inputSchema: {
          type: 'object',
          properties: {
            path: { type: 'string', description: 'Relative file or directory path' },
            recursive: { type: 'boolean', description: 'Allow deleting non-empty directories' },
          },
          required: ['path'],
          additionalProperties: false,
        },
      },
      {
        name: 'cpanel_uapi',
        description: 'Invoke cPanel UAPI directly (domains, SSL, databases, email, cron).',
        inputSchema: {
          type: 'object',
          properties: {
            module: { type: 'string', description: 'UAPI module name, e.g. DomainInfo' },
            func: { type: 'string', description: 'UAPI function name, e.g. list_domains' },
            args: { type: 'object', description: 'Key-value string parameters for UAPI' },
          },
          required: ['module', 'func'],
          additionalProperties: false,
        },
      }
    );
  }

  if (!config.readOnly && !config.noShell) {
    tools.push({
      name: 'shell_exec',
      description: 'Execute a shell command in the confined host root with timeout and output limits.',
      inputSchema: {
        type: 'object',
        properties: {
          command: { type: 'string', description: 'Command string to run' },
          cwd: { type: 'string', description: 'Optional relative subdirectory' },
          timeoutMs: { type: 'number', description: 'Timeout in ms (default 30000, max 60000)' },
        },
        required: ['command'],
        additionalProperties: false,
      },
    });
  }

  return tools;
}

async function runHostInfo(config) {
  let disk = 'unavailable';
  try {
    const { stdout } = await execFileAsync('df', ['-h', config.home], { timeout: 5000 });
    disk = stdout.trim();
  } catch {
    // Non-fatal on restricted environments
  }
  return {
    hostname: os.hostname(),
    platform: os.platform(),
    arch: os.arch(),
    release: os.release(),
    node: process.version,
    uptimeSeconds: Math.floor(os.uptime()),
    home: config.home,
    hostRootWritable: isHostRootWritable(config),
    effectiveUser: getEffectiveUser(config),
    mode: currentModeLabel(config),
    disk,
  };
}

function runFsList(config, relPath = '.') {
  if (getDropIdsIfNeeded(config)) {
    return runFsOpAsDropped(config, 'fs_list', { path: relPath });
  }
  const { realRoot, target } = resolveConfinedPath(config.home, relPath);
  const stat = fs.statSync(target);
  if (!stat.isDirectory()) {
    throw new Error('Target path is not a directory.');
  }
  const entries = fs.readdirSync(target, { withFileTypes: true }).map((entry) => {
    const full = path.join(target, entry.name);
    let size = 0;
    let mtime = null;
    try {
      const s = fs.lstatSync(full);
      size = s.size;
      mtime = s.mtime.toISOString();
    } catch {
      // Ignore unreadable entries
    }
    return {
      name: entry.name,
      type: entry.isDirectory() ? 'dir' : entry.isSymbolicLink() ? 'symlink' : 'file',
      size,
      mtime,
    };
  });
  return {
    path: path.relative(realRoot, target) || '.',
    entries,
  };
}

function runFsRead(config, relPath) {
  if (typeof relPath !== 'string' || !relPath.trim()) {
    throw new Error('Missing required "path" string.');
  }
  if (getDropIdsIfNeeded(config)) {
    return runFsOpAsDropped(config, 'fs_read', { path: relPath });
  }
  const { realRoot, target } = resolveConfinedPath(config.home, relPath);
  const stat = fs.statSync(target);
  if (!stat.isFile()) {
    throw new Error('Target path is not a regular file.');
  }
  if (stat.size > MAX_READ_BYTES) {
    throw new Error(\`File exceeds \${MAX_READ_BYTES} byte read limit.\`);
  }
  return {
    path: path.relative(realRoot, target),
    size: stat.size,
    content: fs.readFileSync(target, 'utf8'),
  };
}

function runFsWrite(config, relPath, content) {
  if (config.readOnly) throw new Error('Server is running in --read-only mode.');
  if (typeof relPath !== 'string' || !relPath.trim()) {
    throw new Error('Missing required "path" string.');
  }
  if (typeof content !== 'string') {
    throw new Error('Missing required "content" string.');
  }
  if (Buffer.byteLength(content, 'utf8') > MAX_BODY_BYTES) {
    throw new Error('Content exceeds 1 MB write limit.');
  }
  if (getDropIdsIfNeeded(config)) {
    return runFsOpAsDropped(config, 'fs_write', { path: relPath, content });
  }
  const { realRoot, target } = resolveConfinedPath(config.home, relPath);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, content, 'utf8');
  return {
    ok: true,
    path: path.relative(realRoot, target),
    bytesWritten: Buffer.byteLength(content, 'utf8'),
  };
}

function runFsSearch(config, query, relPath = '.', searchContent = false, maxResults = 50) {
  if (typeof query !== 'string' || !query.trim()) {
    throw new Error('Missing required "query" string.');
  }
  if (getDropIdsIfNeeded(config)) {
    return runFsOpAsDropped(config, 'fs_search', { query, path: relPath, searchContent: Boolean(searchContent), maxResults });
  }
  const needle = query.toLowerCase();
  const limit = Math.min(Math.max(Number(maxResults) || 50, 1), 200);
  const { realRoot, target } = resolveConfinedPath(config.home, relPath);
  const stat = fs.statSync(target);
  if (!stat.isDirectory()) {
    throw new Error('Search target path is not a directory.');
  }

  const matches = [];
  let scanned = 0;
  let truncated = false;
  const stack = [target];

  while (stack.length > 0 && matches.length < limit && scanned < MAX_SEARCH_FILES) {
    const dir = stack.pop();
    let entries = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (matches.length >= limit || scanned >= MAX_SEARCH_FILES) {
        truncated = true;
        break;
      }
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_SEARCH_DIRS.has(entry.name)) {
          stack.push(full);
        }
        continue;
      }
      if (!entry.isFile()) continue;
      scanned += 1;
      const rel = path.relative(realRoot, full);
      const nameHit = entry.name.toLowerCase().includes(needle);
      let contentHit = null;

      if (searchContent) {
        try {
          const st = fs.statSync(full);
          if (st.size <= MAX_READ_BYTES) {
            const buf = fs.readFileSync(full);
            if (!buf.subarray(0, 1024).includes(0)) {
              const lines = buf.toString('utf8').split(/\\r?\\n/);
              for (let i = 0; i < lines.length; i++) {
                if (lines[i].toLowerCase().includes(needle)) {
                  contentHit = { line: i + 1, snippet: lines[i].slice(0, 200) };
                  break;
                }
              }
            }
          }
        } catch {
          // Skip unreadable files
        }
      }

      if (nameHit || contentHit) {
        matches.push({
          path: rel,
          matchType: nameHit && contentHit ? 'both' : nameHit ? 'name' : 'content',
          ...(contentHit || {}),
        });
      }
    }
  }

  if (stack.length > 0 && scanned >= MAX_SEARCH_FILES) truncated = true;
  return {
    query,
    path: path.relative(realRoot, target) || '.',
    contentSearch: Boolean(searchContent),
    matches,
    scanned,
    truncated,
  };
}

function runFsPatch(config, relPath, search, replace, replaceAll = false) {
  if (config.readOnly) throw new Error('Server is running in --read-only mode.');
  if (typeof relPath !== 'string' || !relPath.trim()) {
    throw new Error('Missing required "path" string.');
  }
  if (typeof search !== 'string' || search.length === 0) {
    throw new Error('Missing required non-empty "search" string.');
  }
  if (typeof replace !== 'string') {
    throw new Error('Missing required "replace" string.');
  }
  if (getDropIdsIfNeeded(config)) {
    return runFsOpAsDropped(config, 'fs_patch', { path: relPath, search, replace, replaceAll: Boolean(replaceAll) });
  }
  const { realRoot, target } = resolveConfinedPath(config.home, relPath);
  const stat = fs.statSync(target);
  if (!stat.isFile()) {
    throw new Error('Target path is not a regular file.');
  }
  if (stat.size > MAX_BODY_BYTES) {
    throw new Error('File exceeds 1 MB patch limit.');
  }
  const original = fs.readFileSync(target, 'utf8');
  const parts = original.split(search);
  const count = parts.length - 1;
  if (count === 0) {
    throw new Error('Search text was not found in target file.');
  }
  if (count > 1 && !replaceAll) {
    throw new Error(\`Search text matched \${count} times. Provide more context or pass replaceAll: true.\`);
  }
  const updated = replaceAll ? parts.join(replace) : original.replace(search, () => replace);
  if (Buffer.byteLength(updated, 'utf8') > MAX_BODY_BYTES) {
    throw new Error('Patched file exceeds 1 MB size limit.');
  }
  fs.writeFileSync(target, updated, 'utf8');
  return {
    ok: true,
    path: path.relative(realRoot, target),
    replacements: replaceAll ? count : 1,
  };
}

function runLogTail(config, sourcePath = 'tunnel', lines = 50) {
  const count = Math.min(Math.max(Number(lines) || 50, 1), 500);
  const shortcuts = {
    fik: LOG_FILE,
    tunnel: TUNNEL_LOG_FILE,
    server: SERVER_LOG_FILE,
  };
  const key = typeof sourcePath === 'string' && sourcePath.trim() ? sourcePath.trim() : 'tunnel';
  const isShortcut = Object.prototype.hasOwnProperty.call(shortcuts, key);
  let target = '';
  let label = key;

  if (isShortcut) {
    if (getDropIdsIfNeeded(config)) {
      throw new Error('Internal fik log shortcuts (fik, server, tunnel) are blocked when running as root with noRoot enabled because ~/.fik is owned by root. Run "fik logs <name>" on the host terminal, pass a log file path inside the host root, or start with --allow-root if you explicitly trust the agent.');
    }
    target = shortcuts[key];
    if (!fs.existsSync(target)) {
      return { source: label, lines: count, exists: false, content: '' };
    }
  } else {
    if (getDropIdsIfNeeded(config)) {
      return runFsOpAsDropped(config, 'log_tail', { path: key, lines: count });
    }
    const resolved = resolveConfinedPath(config.home, key);
    target = resolved.target;
    label = path.relative(resolved.realRoot, target);
    const st = fs.statSync(target);
    if (!st.isFile()) {
      throw new Error('Target path is not a regular file.');
    }
  }

  const st = fs.statSync(target);
  const maxChunk = 256 * 1024;
  const start = Math.max(0, st.size - maxChunk);
  const len = st.size - start;
  const buf = Buffer.alloc(len);
  const fd = fs.openSync(target, 'r');
  try {
    fs.readSync(fd, buf, 0, len, start);
  } finally {
    fs.closeSync(fd);
  }
  const allLines = buf.toString('utf8').split(/\\r?\\n/);
  if (allLines.length > 0 && allLines[allLines.length - 1] === '') allLines.pop();
  return {
    source: label,
    lines: count,
    exists: true,
    content: allLines.slice(-count).join('\\n'),
  };
}

async function runProcList(config) {
  const drop = config ? getDropIdsIfNeeded(config) : null;
  let user = drop ? drop.user : '';
  if (!drop) {
    try {
      user = os.userInfo().username;
    } catch {
      user = '';
    }
  }
  const uid = !drop && typeof process.getuid === 'function' ? String(process.getuid()) : '';
  const selector = user || uid;
  const args = selector
    ? ['-u', selector, '-o', 'pid=,pcpu=,pmem=,args=']
    : ['-o', 'pid=,pcpu=,pmem=,args='];
  const opts = { timeout: 5000, maxBuffer: MAX_SHELL_OUTPUT };
  if (drop) {
    opts.uid = drop.uid;
    opts.gid = drop.gid;
    opts.env = buildSafeChildEnv(config, drop);
  }
  const { stdout } = await execFileAsync('ps', args, opts);
  const processes = stdout
    .split(/\\r?\\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .slice(0, 200)
    .map((line) => {
      const m = line.match(/^(\\d+)\\s+(\\S+)\\s+(\\S+)\\s+(.*)$/);
      if (!m) return { pid: null, cpu: '', mem: '', command: line };
      return { pid: Number(m[1]), cpu: m[2], mem: m[3], command: m[4].slice(0, 300) };
    });
  const out = { user: selector || 'current', count: processes.length, processes };
  if (drop) {
    out.note = \`Filtered to effective user "\${selector}" because Fik is running as root with noRoot enabled. Pass --allow-root to inspect all host processes.\`;
  }
  return out;
}

async function runCronList(config) {
  const drop = config ? getDropIdsIfNeeded(config) : null;
  try {
    const opts = { timeout: 5000, maxBuffer: MAX_SHELL_OUTPUT };
    if (drop) {
      opts.uid = drop.uid;
      opts.gid = drop.gid;
      opts.env = buildSafeChildEnv(config, drop);
    }
    const { stdout } = await execFileAsync('crontab', ['-l'], opts);
    const entries = stdout
      .split(/\\r?\\n/)
      .map((line) => line.trimEnd())
      .filter((line) => line.trim().length > 0);
    return { entries, note: null };
  } catch (err) {
    const stderr = err && typeof err === 'object' && 'stderr' in err ? String(err.stderr || '') : '';
    if (/no crontab/i.test(stderr)) {
      return { entries: [], note: 'No crontab configured for this user.' };
    }
    if (err && typeof err === 'object' && 'code' in err && err.code === 'ENOENT') {
      return { entries: [], note: 'crontab command is not available on this host.' };
    }
    throw new Error(stderr.trim() || (err instanceof Error ? err.message : String(err)));
  }
}

function runFsDelete(config, relPath, recursive = false) {
  if (config.readOnly) throw new Error('Server is running in --read-only mode.');
  if (typeof relPath !== 'string' || !relPath.trim()) {
    throw new Error('Missing required "path" string.');
  }
  if (getDropIdsIfNeeded(config)) {
    return runFsOpAsDropped(config, 'fs_delete', { path: relPath, recursive: Boolean(recursive) });
  }
  const { realRoot, target } = resolveConfinedPath(config.home, relPath);
  if (target === realRoot) {
    throw new Error('Refusing to delete the configured host root directory.');
  }
  let exists = false;
  try {
    fs.lstatSync(target);
    exists = true;
  } catch {
    exists = false;
  }
  if (!exists) {
    throw new Error('Path does not exist.');
  }
  fs.rmSync(target, { recursive: Boolean(recursive), force: false });
  return { ok: true, deleted: path.relative(realRoot, target) };
}

async function runCpanelUapi(config, moduleName, funcName, argsObj = {}) {
  if (config.readOnly) throw new Error('Server is running in --read-only mode.');
  if (typeof moduleName !== 'string' || !/^[A-Za-z0-9_]+$/.test(moduleName)) {
    throw new Error('Invalid cPanel UAPI module name.');
  }
  if (typeof funcName !== 'string' || !/^[A-Za-z0-9_]+$/.test(funcName)) {
    throw new Error('Invalid cPanel UAPI function name.');
  }
  const argv = ['--output=json', moduleName, funcName];
  if (argsObj && typeof argsObj === 'object' && !Array.isArray(argsObj)) {
    for (const [k, v] of Object.entries(argsObj)) {
      if (!/^[A-Za-z0-9_.-]+$/.test(k)) {
        throw new Error(\`Invalid UAPI parameter key: \${k}\`);
      }
      argv.push(\`\${k}=\${String(v)}\`);
    }
  }
  const uapiBin = fs.existsSync('/usr/bin/uapi') ? '/usr/bin/uapi' : 'uapi';
  const drop = getDropIdsIfNeeded(config);
  const opts = {
    timeout: 20000,
    maxBuffer: MAX_SHELL_OUTPUT,
    cwd: config.home,
    env: buildSafeChildEnv(config, drop),
  };
  if (drop) {
    opts.uid = drop.uid;
    opts.gid = drop.gid;
  }
  let stdout = '';
  let stderr = '';
  try {
    const res = await execFileAsync(uapiBin, argv, opts);
    stdout = res.stdout;
    stderr = res.stderr;
  } catch (err) {
    if (err && typeof err === 'object' && 'code' in err && err.code === 'ENOENT') {
      throw new Error('cPanel UAPI ("uapi") is not available on this host (not a cPanel environment or "uapi" is not in PATH).');
    }
    throw err;
  }
  let parsed = null;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    parsed = stdout;
  }
  return { ok: true, result: parsed, stderr: stderr.trim() || undefined };
}

async function runShellExec(config, command, relCwd = '.', timeoutMs = 30000) {
  if (config.readOnly || config.noShell) {
    throw new Error('shell_exec is disabled in the current mode.');
  }
  if (typeof command !== 'string' || !command.trim()) {
    throw new Error('Missing required "command" string.');
  }
  if (command.length > 4000) {
    throw new Error('Command exceeds 4000 character limit.');
  }
  const policyErr = checkShellPolicy(config, command);
  if (policyErr) {
    throw new Error(policyErr);
  }
  const { target: cwd } = resolveConfinedPath(config.home, relCwd);
  const clampedTimeout = Math.min(Math.max(Number(timeoutMs) || 30000, 1000), 60000);
  const drop = getDropIdsIfNeeded(config);

  return new Promise((resolve) => {
    const spawnOpts = {
      cwd,
      shell: false,
      env: buildSafeChildEnv(config, drop),
    };
    if (drop) {
      spawnOpts.uid = drop.uid;
      spawnOpts.gid = drop.gid;
    }
    const child = spawn('/bin/sh', ['-c', command], spawnOpts);
    let stdout = '';
    let stderr = '';
    let truncated = false;
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, clampedTimeout);

    child.stdout.on('data', (chunk) => {
      if (stdout.length < MAX_SHELL_OUTPUT) {
        stdout += chunk.toString('utf8').slice(0, MAX_SHELL_OUTPUT - stdout.length);
      } else {
        truncated = true;
      }
    });
    child.stderr.on('data', (chunk) => {
      if (stderr.length < MAX_SHELL_OUTPUT) {
        stderr += chunk.toString('utf8').slice(0, MAX_SHELL_OUTPUT - stderr.length);
      } else {
        truncated = true;
      }
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      resolve({ ok: false, error: err.message });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({
        ok: code === 0 && !timedOut,
        exitCode: code,
        timedOut,
        truncated,
        stdout,
        stderr,
      });
    });
  });
}

async function executeTool(config, name, args = {}) {
  switch (name) {
    case 'host_info':
      return runHostInfo(config);
    case 'log_tail':
      return runLogTail(config, args.path, args.lines);
    case 'proc_list':
      return runProcList(config);
    case 'cron_list':
      return runCronList(config);
    case 'fs_list':
      return runFsList(config, args.path);
    case 'fs_search':
      return runFsSearch(config, args.query, args.path, args.content, args.maxResults);
    case 'fs_read':
      return runFsRead(config, args.path);
    case 'fs_write':
      return runFsWrite(config, args.path, args.content);
    case 'fs_patch':
      return runFsPatch(config, args.path, args.search, args.replace, args.replaceAll);
    case 'fs_delete':
      return runFsDelete(config, args.path, args.recursive);
    case 'cpanel_uapi':
      return runCpanelUapi(config, args.module, args.func, args.args);
    case 'shell_exec':
      return runShellExec(config, args.command, args.cwd, args.timeoutMs);
    default:
      throw new Error(\`Unknown tool: \${name}\`);
  }
}

const SUPPORTED_MCP_VERSIONS = ['2026-07-28', '2025-11-25', '2025-06-18', '2025-03-26'];

async function handleMcpRpc(config, payload) {
  if (!payload || typeof payload !== 'object' || payload.jsonrpc !== '2.0') {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request.' } };
  }
  const { id = null, method, params = {} } = payload;

  try {
    if (method === 'server/discover') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          resultType: 'complete',
          supportedVersions: SUPPORTED_MCP_VERSIONS,
          capabilities: { tools: {} },
          _meta: {
            'io.modelcontextprotocol/serverInfo': { name: 'fik-host', version: VERSION },
          },
          ttlMs: 3600000,
          cacheScope: 'private',
        },
      };
    }
    if (method === 'initialize') {
      const requested = params && typeof params.protocolVersion === 'string' ? params.protocolVersion : '';
      const negotiated = SUPPORTED_MCP_VERSIONS.includes(requested) ? requested : '2025-03-26';
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: negotiated,
          capabilities: { tools: {} },
          serverInfo: { name: 'fik-host', version: VERSION },
        },
      };
    }
    if (method === 'notifications/initialized') {
      return null;
    }
    if (method === 'ping') {
      return { jsonrpc: '2.0', id, result: {} };
    }
    if (method === 'tools/list') {
      return { jsonrpc: '2.0', id, result: { tools: getToolDefinitions(config) } };
    }
    if (method === 'tools/call') {
      const result = await executeTool(config, params.name, params.arguments || {});
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
        },
      };
    }
    return { jsonrpc: '2.0', id, error: { code: -32601, message: \`Method not found: \${method}\` } };
  } catch (err) {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        isError: true,
        content: [{ type: 'text', text: err instanceof Error ? err.message : String(err) }],
      },
    };
  }
}

function sanitizeLogToken(val, maxLen = 80) {
  const cleaned = String(val || '').replace(/[^\\x21-\\x7E]/g, '').slice(0, maxLen);
  return cleaned || '-';
}

function getClientIp(req) {
  const cf = req.headers['cf-connecting-ip'];
  if (typeof cf === 'string' && cf.trim()) return sanitizeLogToken(cf.trim(), 64);
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.trim()) return sanitizeLogToken(xff.split(',')[0].trim(), 64);
  return sanitizeLogToken(req.socket && req.socket.remoteAddress ? req.socket.remoteAddress : '', 64);
}

function appendAuditLog(entry) {
  try {
    ensureDirs();
    const extra = entry.meta ? \` \${entry.meta}\` : '';
    const line = \`\${new Date().toISOString()} \${entry.status} \${entry.durationMs}ms \${sanitizeLogToken(entry.method, 12)} \${sanitizeLogToken(entry.pathname, 120)} \${sanitizeLogToken(entry.detail, 80)} \${sanitizeLogToken(entry.ip, 64)}\${extra}\\n\`;
    fs.appendFileSync(AUDIT_LOG_FILE, line, { encoding: 'utf8', mode: 0o600 });
  } catch {
    // Audit logging must never crash request handling
  }
}

function clearAuditLogs(rt) {
  rt.activity = [];
  try {
    ensureDirs();
    fs.writeFileSync(AUDIT_LOG_FILE, '', { encoding: 'utf8', mode: 0o600 });
  } catch {
    // Ignore file reset failures when clearing in-memory view
  }
}

function summarizeCommandDetail(toolOrPath, args) {
  if (!args || typeof args !== 'object') return '';
  if (toolOrPath === 'shell_exec' || toolOrPath === '/api/v1/shell/exec') {
    return typeof args.command === 'string' ? args.command.replace(/[\\r\\n]+/g, ' ').slice(0, 240) : '';
  }
  if (toolOrPath === 'fs_write' || toolOrPath === 'fs_read' || toolOrPath === 'fs_patch' || toolOrPath === 'fs_delete' || toolOrPath === 'fs_list' || toolOrPath === 'log_tail' ||
      toolOrPath.startsWith('/api/v1/fs/') || toolOrPath === '/api/v1/logs/tail') {
    const q = typeof args.query === 'string' ? \`query="\${args.query}" \` : '';
    const p = typeof args.path === 'string' ? args.path : '';
    return (q + p).trim().slice(0, 200);
  }
  if (toolOrPath === 'cpanel_uapi' || toolOrPath === '/api/v1/cpanel/uapi') {
    const m = typeof args.module === 'string' ? args.module : '';
    const f = typeof args.func === 'string' ? args.func : '';
    return m || f ? \`\${m}.\${f}\` : '';
  }
  return '';
}

function sendHtml(res, status, html) {
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'",
  });
  res.end(html);
}

function renderWebUiHtml() {
  return \`<!doctype html>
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
</html>\`;
}

async function detectKeepaliveTools() {
  return {
    tmux: await hasCommand('tmux'),
    screen: await hasCommand('screen'),
    nohup: await hasCommand('nohup'),
  };
}

function stopKeepaliveWorker(runtime) {
  if (runtime.kaTimer) {
    clearInterval(runtime.kaTimer);
    runtime.kaTimer = null;
  }
  if (runtime.kaPid) {
    killPid(runtime.kaPid);
    runtime.kaPid = null;
  }
  try { spawn('tmux', ['kill-session', '-t', KA_SESSION_NAME], { stdio: 'ignore' }).on('error', () => {}); } catch {}
  try { spawn('screen', ['-S', KA_SESSION_NAME, '-X', 'quit'], { stdio: 'ignore' }).on('error', () => {}); } catch {}
}

async function applyKeepaliveMode(runtime, port, mode) {
  const valid = ['off', 'ping', 'tmux', 'screen', 'nohup'];
  if (!valid.includes(mode)) throw new Error('Invalid keepalive mode. Use off, ping, tmux, screen, or nohup.');
  stopKeepaliveWorker(runtime);
  runtime.kaMode = 'off';

  if (mode === 'off') {
    const st = readState();
    if (st) { st.keepalivePid = null; st.keepaliveMode = 'off'; writeState(st); }
    return;
  }
  if (mode === 'ping') {
    const doPing = async () => {
      try {
        await fetch(\`http://127.0.0.1:\${port}/health\`, { signal: AbortSignal.timeout(5000) });
        runtime.kaLastPingAt = new Date().toISOString();
        runtime.kaPingCount += 1;
      } catch {}
    };
    await doPing();
    runtime.kaTimer = setInterval(doPing, 60000);
    runtime.kaTimer.unref();
    runtime.kaMode = 'ping';
    const st = readState();
    if (st) { st.keepalivePid = null; st.keepaliveMode = 'ping'; writeState(st); }
    return;
  }

  const avail = await detectKeepaliveTools();
  if (!avail[mode]) {
    throw new Error(\`\${mode} is not installed on this host.\`);
  }
  const pingCmd = \`while true; do curl -fsS --max-time 5 http://127.0.0.1:\${port}/health >/dev/null 2>&1 || true; sleep 60; done\`;
  if (mode === 'tmux') {
    const p = spawn('tmux', ['new-session', '-d', '-s', KA_SESSION_NAME, '--', 'sh', '-c', pingCmd], { stdio: 'ignore', detached: true });
    p.unref();
  } else if (mode === 'screen') {
    const p = spawn('screen', ['-dmS', KA_SESSION_NAME, 'sh', '-c', pingCmd], { stdio: 'ignore', detached: true });
    p.unref();
  } else {
    const p = spawn('nohup', ['sh', '-c', pingCmd], { stdio: 'ignore', detached: true });
    p.unref();
    runtime.kaPid = p.pid || null;
  }
  runtime.kaMode = mode;
  runtime.kaLastPingAt = new Date().toISOString();
  runtime.kaPingCount += 1;
  const st = readState();
  if (st) { st.keepalivePid = runtime.kaPid; st.keepaliveMode = mode; writeState(st); }
}

async function buildUiStatePayload(config, runtime, csrf, mustChangePassword) {
  const st = readState();
  const avail = await detectKeepaliveTools();
  const now = Date.now();
  const expiresAtMs = runtime.sessionExpiresAt || 0;
  const remainingSec = expiresAtMs ? Math.max(0, Math.floor((expiresAtMs - now) / 1000)) : null;
  const isRoot = isRunningAsRoot();
  return {
    ok: true,
    version: VERSION,
    mode: currentModeLabel(config),
    permissions: {
      readOnly: Boolean(config.readOnly),
      noShell: Boolean(config.noShell),
      noSudo: Boolean(config.noSudo),
      noRoot: Boolean(config.noRoot),
    },
    runningAsRoot: isRoot,
    privilegesDropped: isRoot && Boolean(config.noRoot),
    effectiveUser: getEffectiveUser(config),
    adminName: runtime.adminName || '',
    passwordChanged: Boolean(runtime.passwordChanged),
    mustChangePassword: Boolean(mustChangePassword),
    minPasswordLength: UI_MIN_PASSWORD_LEN,
    startupCodeExpiresAt: !runtime.passwordChanged && runtime.startupCodeExpiresAt ? new Date(runtime.startupCodeExpiresAt).toISOString() : null,
    expiresAt: expiresAtMs ? new Date(expiresAtMs).toISOString() : null,
    remainingSec,
    keepalive: {
      mode: runtime.kaMode,
      pid: runtime.kaPid,
      lastPingAt: runtime.kaLastPingAt,
      pingCount: runtime.kaPingCount,
      available: avail,
    },
    home: config.home,
    mcpUrl: st && st.mcpUrl ? st.mcpUrl : '',
    apiUrl: st && st.apiUrl ? st.apiUrl : '',
    startedAt: st && st.startedAt ? st.startedAt : '',
    csrf: csrf || '',
  };
}

function recordActivity(runtime, entry) {
  runtime.activity.unshift(entry);
  if (runtime.activity.length > MAX_ACTIVITY_LOGS) {
    runtime.activity.length = MAX_ACTIVITY_LOGS;
  }
}

function createServer(config, runtime) {
  const nowInit = Date.now();
  const rt = runtime || {
    uiSalt: crypto.randomBytes(16).toString('hex'),
    uiPassHash: '',
    passwordChanged: false,
    adminName: '',
    startupCodeExpiresAt: nowInit + parseStartupCodeTtlMs(),
    sessionStartedAt: nowInit,
    sessionExpiresAt: nowInit + parseMaxLifetimeMs({ maxLifetimeMin: DEFAULT_MAX_LIFETIME_MIN }),
    uiSessions: new Map(),
    failCount: 0,
    lockUntil: 0,
    lastFailAt: 0,
    activity: [],
    kaMode: 'off',
    kaTimer: null,
    kaPid: null,
    kaLastPingAt: null,
    kaPingCount: 0,
    port: 0,
  };
  if (!rt.uiPassHash && config.uiPassword) {
    rt.uiPassHash = hashUiPassword(rt.uiSalt, config.uiPassword);
  }

  return http.createServer(async (req, res) => {
    const startedAt = Date.now();
    const parsedUrl = new URL(req.url || '/', 'http://127.0.0.1');
    const pathname = parsedUrl.pathname;
    const ip = getClientIp(req);
    let detail = '-';
    let cmdSummary = '';
    let blockedErr = '';

    res.once('finish', () => {
      if ((pathname === '/health' && req.method === 'GET') || pathname === '/' || pathname === '/ui' || pathname.startsWith('/ui/api/')) return;
      const nowIso = new Date().toISOString();
      const durationMs = Math.max(0, Date.now() - startedAt);
      const logDetail = cmdSummary ? \`\${detail} \${cmdSummary}\` : detail;
      const modeLabel = currentModeLabel(config);
      const effUser = getEffectiveUser(config);
      const metaStr = \`mode=\${sanitizeLogToken(modeLabel.replace(/\\s+/g, ''), 40)} root=\${sanitizeLogToken(config.home, 80)} user=\${sanitizeLogToken(effUser, 32)}\`;
      appendAuditLog({
        status: res.statusCode,
        durationMs,
        method: req.method || 'GET',
        pathname,
        detail: logDetail,
        ip,
        meta: metaStr,
      });
      recordActivity(rt, {
        time: nowIso,
        status: res.statusCode,
        durationMs,
        method: req.method || 'GET',
        path: pathname,
        action: detail !== '-' ? detail : \`\${req.method || 'GET'} \${pathname}\`,
        command: cmdSummary || pathname,
        blocked: Boolean(blockedErr),
        error: blockedErr || '',
        ip,
        mode: modeLabel,
        readOnly: Boolean(config.readOnly),
        noRoot: Boolean(config.noRoot),
        hostRoot: config.home,
        effectiveUser: effUser,
      });
    });

    if (rt.sessionExpiresAt && Date.now() >= rt.sessionExpiresAt) {
      return sendJson(res, 410, { error: 'Session expired (maximum lifetime reached). Run start fik for a new session.' });
    }

    if (pathname === '/health' && req.method === 'GET') {
      return sendJson(res, 200, { ok: true, service: 'fik' });
    }

    if ((pathname === '/' || pathname === '/ui') && req.method === 'GET') {
      return sendHtml(res, 200, renderWebUiHtml());
    }

    if (pathname.startsWith('/ui/api/')) {
      if (verifyBearer(req, config.apiKey)) {
        return sendJson(res, 403, { error: 'Agent API key cannot access Web UI controls or change password.' });
      }
      try {
        if (pathname === '/ui/api/login' && req.method === 'POST') {
          const retryAfter = checkGlobalLockout(rt);
          if (retryAfter > 0) {
            res.setHeader('Retry-After', String(retryAfter));
            return sendJson(res, 429, { error: \`Too many failed attempts. Locked for \${retryAfter} seconds.\` });
          }
          const body = await readJsonBody(req);
          if (!rt.passwordChanged && rt.startupCodeExpiresAt && Date.now() > rt.startupCodeExpiresAt) {
            return sendJson(res, 401, { error: 'Startup password expired. Run start fik again to generate a new code.' });
          }
          if (!rt.uiPassHash || !verifyUiPassword(rt, body.password)) {
            recordGlobalAuthFailure(rt);
            const lockWait = checkGlobalLockout(rt);
            if (lockWait > 0) {
              res.setHeader('Retry-After', String(lockWait));
              return sendJson(res, 429, { error: \`Too many failed attempts. Locked for \${lockWait} seconds.\` });
            }
            return sendJson(res, 401, { error: 'Invalid password.' });
          }
          resetGlobalAuthFailures(rt);
          const token = crypto.randomBytes(32).toString('hex');
          const csrf = crypto.randomBytes(24).toString('hex');
          const mustChangePassword = !rt.passwordChanged;
          rt.uiSessions.set(token, { csrf, mustChangePassword, expiresAt: Date.now() + UI_SESSION_TTL_MS });
          const cookie = \`fik_ui=\${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400\${isHttpsRequest(req) ? '; Secure' : ''}\`;
          res.setHeader('Set-Cookie', cookie);
          return sendJson(res, 200, { ok: true, csrf, passwordChanged: Boolean(rt.passwordChanged), mustChangePassword });
        }

        const sess = getUiSession(req, rt);
        if (!sess) {
          return sendJson(res, 401, { error: 'Authentication required.' });
        }

        if (req.method === 'POST') {
          const hdrCsrf = String(req.headers['x-fik-csrf'] || '');
          if (!hdrCsrf || !crypto.timingSafeEqual(sha256(hdrCsrf), sha256(sess.csrf))) {
            return sendJson(res, 403, { error: 'Invalid CSRF token.' });
          }
        }

        if (pathname === '/ui/api/logout' && req.method === 'POST') {
          rt.uiSessions.delete(sess.token);
          res.setHeader('Set-Cookie', \`fik_ui=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0\${isHttpsRequest(req) ? '; Secure' : ''}\`);
          return sendJson(res, 200, { ok: true });
        }
        if (pathname === '/ui/api/state' && req.method === 'GET') {
          return sendJson(res, 200, await buildUiStatePayload(config, rt, sess.csrf, sess.mustChangePassword));
        }
        if (pathname === '/ui/api/password' && req.method === 'POST') {
          const retryAfter = checkGlobalLockout(rt);
          if (retryAfter > 0) {
            res.setHeader('Retry-After', String(retryAfter));
            return sendJson(res, 429, { error: \`Too many failed attempts. Locked for \${retryAfter} seconds.\` });
          }
          const body = await readJsonBody(req);
          const canSkipCurrent = sess.mustChangePassword && !rt.passwordChanged && typeof body.currentPassword !== 'string';
          if (!canSkipCurrent) {
            if (!verifyUiPassword(rt, body.currentPassword)) {
              recordGlobalAuthFailure(rt);
              const lockWait = checkGlobalLockout(rt);
              if (lockWait > 0) {
                res.setHeader('Retry-After', String(lockWait));
                return sendJson(res, 429, { error: \`Too many failed attempts. Locked for \${lockWait} seconds.\` });
              }
              return sendJson(res, 401, { error: 'Current password is incorrect.' });
            }
          }
          const nextPw = typeof body.newPassword === 'string' ? body.newPassword : '';
          if (nextPw.length < UI_MIN_PASSWORD_LEN || nextPw.length > 128) {
            return sendJson(res, 400, { error: \`New password must be \${UI_MIN_PASSWORD_LEN}-128 characters.\` });
          }
          if (typeof body.adminName === 'string') {
            const cleanedName = body.adminName.replace(/[\\x00-\\x1f\\x7f]/g, '').trim().slice(0, 48);
            if (!cleanedName) {
              return sendJson(res, 400, { error: 'Display name cannot be empty.' });
            }
            rt.adminName = cleanedName;
          } else if (!rt.adminName) {
            rt.adminName = 'admin';
          }
          resetGlobalAuthFailures(rt);
          rt.uiSalt = crypto.randomBytes(16).toString('hex');
          rt.uiPassHash = hashUiPassword(rt.uiSalt, nextPw);
          rt.passwordChanged = true;
          rt.startupCodeExpiresAt = 0;
          const newCsrf = crypto.randomBytes(24).toString('hex');
          rt.uiSessions.clear();
          rt.uiSessions.set(sess.token, { csrf: newCsrf, mustChangePassword: false, expiresAt: Date.now() + UI_SESSION_TTL_MS });
          const st = readState();
          if (st) { st.uiPasswordChanged = true; writeState(st); }
          return sendJson(res, 200, { ok: true, csrf: newCsrf, mustChangePassword: false, adminName: rt.adminName });
        }

        if (sess.mustChangePassword) {
          return sendJson(res, 403, { error: 'Password change required before accessing controls or logs.' });
        }

        if (pathname === '/ui/api/logs' && req.method === 'GET') {
          const rawLimit = Number(parsedUrl.searchParams.get('limit') || 100);
          const limit = Math.min(Math.max(Number.isFinite(rawLimit) ? Math.floor(rawLimit) : 100, 1), MAX_ACTIVITY_LOGS);
          return sendJson(res, 200, { ok: true, entries: rt.activity.slice(0, limit) });
        }
        if (pathname === '/ui/api/logs/clear' && req.method === 'POST') {
          clearAuditLogs(rt);
          return sendJson(res, 200, { ok: true, cleared: true });
        }
        if (pathname === '/ui/api/stop' && req.method === 'POST') {
          sendJson(res, 200, { ok: true, stopping: true });
          const stopper = rt.onShutdown;
          if (typeof stopper === 'function') {
            setTimeout(() => stopper('stopped-via-web-ui'), 150);
          }
          return;
        }
        if (pathname === '/ui/api/permissions' && req.method === 'POST') {
          const body = await readJsonBody(req);
          if (typeof body.readOnly === 'boolean') config.readOnly = body.readOnly;
          if (typeof body.noShell === 'boolean') config.noShell = body.noShell;
          if (typeof body.noSudo === 'boolean') config.noSudo = body.noSudo;
          if (typeof body.noRoot === 'boolean') config.noRoot = body.noRoot;
          const st = readState();
          if (st) {
            st.mode = currentModeLabel(config);
            st.permissions = {
              readOnly: Boolean(config.readOnly),
              noShell: Boolean(config.noShell),
              noSudo: Boolean(config.noSudo),
              noRoot: Boolean(config.noRoot),
            };
            writeState(st);
          }
          return sendJson(res, 200, await buildUiStatePayload(config, rt, sess.csrf, false));
        }
        if (pathname === '/ui/api/keepalive' && req.method === 'POST') {
          const body = await readJsonBody(req);
          await applyKeepaliveMode(rt, rt.port || 0, String(body.mode || 'off'));
          return sendJson(res, 200, await buildUiStatePayload(config, rt, sess.csrf, false));
        }
        return sendJson(res, 404, { error: 'Not found.' });
      } catch (err) {
        return sendJson(res, 400, { error: err instanceof Error ? err.message : String(err) });
      }
    }

    if (!verifyBearer(req, config.apiKey)) {
      return sendJson(res, 401, { error: 'Unauthorized. Provide Authorization: Bearer <api_key>.' });
    }

    try {
      if (pathname === '/mcp') {
        const reqProto = typeof req.headers['mcp-protocol-version'] === 'string' ? req.headers['mcp-protocol-version'].trim() : '';
        res.setHeader('MCP-Protocol-Version', SUPPORTED_MCP_VERSIONS.includes(reqProto) ? reqProto : SUPPORTED_MCP_VERSIONS[0]);
        if (req.method === 'GET') {
          return sendJson(res, 200, {
            name: 'fik-host',
            version: VERSION,
            transport: 'streamable-http',
            protocolVersions: SUPPORTED_MCP_VERSIONS,
            tools: getToolDefinitions(config).map((t) => t.name),
          });
        }
        if (req.method === 'POST') {
          const body = await readJsonBody(req);
          if (body && typeof body.method === 'string') {
            if (body.method === 'tools/call' && body.params && typeof body.params.name === 'string') {
              detail = \`tools/call:\${body.params.name}\`;
              cmdSummary = summarizeCommandDetail(body.params.name, body.params.arguments);
            } else {
              detail = body.method;
            }
          }
          const reply = await handleMcpRpc(config, body);
          if (reply === null) {
            res.writeHead(204);
            res.end();
            return;
          }
          if (reply && reply.result && reply.result.isError && Array.isArray(reply.result.content) && reply.result.content[0]) {
            blockedErr = String(reply.result.content[0].text || '').slice(0, 140);
          }
          return sendJson(res, 200, reply);
        }
        return sendJson(res, 405, { error: 'Use POST for MCP JSON-RPC requests.' });
      }

      if (pathname === '/api/v1/host/info' && req.method === 'GET') {
        return sendJson(res, 200, await runHostInfo(config));
      }
      if (pathname === '/api/v1/logs/tail' && req.method === 'GET') {
        cmdSummary = summarizeCommandDetail(pathname, { path: parsedUrl.searchParams.get('path') || 'tunnel' });
        return sendJson(res, 200, runLogTail(config, parsedUrl.searchParams.get('path') || 'tunnel', parsedUrl.searchParams.get('lines')));
      }
      if (pathname === '/api/v1/proc/list' && req.method === 'GET') {
        return sendJson(res, 200, await runProcList(config));
      }
      if (pathname === '/api/v1/cron/list' && req.method === 'GET') {
        return sendJson(res, 200, await runCronList(config));
      }
      if (pathname === '/api/v1/fs/list' && req.method === 'GET') {
        cmdSummary = summarizeCommandDetail(pathname, { path: parsedUrl.searchParams.get('path') || '.' });
        return sendJson(res, 200, runFsList(config, parsedUrl.searchParams.get('path') || '.'));
      }
      if (pathname === '/api/v1/fs/search' && req.method === 'GET') {
        const contentParam = parsedUrl.searchParams.get('content');
        const searchContent = contentParam === 'true' || contentParam === '1';
        cmdSummary = summarizeCommandDetail(pathname, { query: parsedUrl.searchParams.get('query') || '', path: parsedUrl.searchParams.get('path') || '.' });
        return sendJson(
          res,
          200,
          runFsSearch(
            config,
            parsedUrl.searchParams.get('query') || '',
            parsedUrl.searchParams.get('path') || '.',
            searchContent,
            parsedUrl.searchParams.get('maxResults')
          )
        );
      }
      if (pathname === '/api/v1/fs/read' && req.method === 'GET') {
        cmdSummary = summarizeCommandDetail(pathname, { path: parsedUrl.searchParams.get('path') || '' });
        return sendJson(res, 200, runFsRead(config, parsedUrl.searchParams.get('path') || ''));
      }
      if (pathname === '/api/v1/fs/write' && req.method === 'POST') {
        const body = await readJsonBody(req);
        cmdSummary = summarizeCommandDetail(pathname, body);
        return sendJson(res, 200, runFsWrite(config, body.path, body.content));
      }
      if (pathname === '/api/v1/fs/patch' && req.method === 'POST') {
        const body = await readJsonBody(req);
        cmdSummary = summarizeCommandDetail(pathname, body);
        return sendJson(res, 200, runFsPatch(config, body.path, body.search, body.replace, body.replaceAll));
      }
      if (pathname === '/api/v1/fs/delete' && req.method === 'DELETE') {
        const body = await readJsonBody(req);
        cmdSummary = summarizeCommandDetail(pathname, { path: body.path || parsedUrl.searchParams.get('path') });
        return sendJson(res, 200, runFsDelete(config, body.path || parsedUrl.searchParams.get('path'), body.recursive));
      }
      if (pathname === '/api/v1/cpanel/uapi' && req.method === 'POST') {
        const body = await readJsonBody(req);
        cmdSummary = summarizeCommandDetail(pathname, body);
        return sendJson(res, 200, await runCpanelUapi(config, body.module, body.func, body.args));
      }
      if (pathname === '/api/v1/shell/exec' && req.method === 'POST') {
        const body = await readJsonBody(req);
        cmdSummary = summarizeCommandDetail(pathname, body);
        return sendJson(res, 200, await runShellExec(config, body.command, body.cwd, body.timeoutMs));
      }

      return sendJson(res, 404, { error: 'Not found.' });
    } catch (err) {
      blockedErr = err instanceof Error ? err.message : String(err);
      return sendJson(res, 400, { error: blockedErr });
    }
  });
}

async function downloadWithFetch(url, dest) {
  const res = await fetch(url, { redirect: 'follow', signal: AbortSignal.timeout(180000) });
  if (!res.ok || !res.body) {
    throw new Error(\`HTTP \${res.status} \${res.statusText} from \${res.url || url}\`);
  }
  const out = fs.createWriteStream(dest);
  await pipeline(Readable.fromWeb(res.body), out);
}

async function downloadBinary(url, dest) {
  const errors = [];

  for (const args of [
    ['-4', '-fL', '--show-error', '--connect-timeout', '15', '--retry', '2', url, '-o', dest],
    ['-fL', '--show-error', '--connect-timeout', '15', '--retry', '1', url, '-o', dest],
  ]) {
    try {
      await execFileAsync('curl', args, { timeout: 180000 });
      return;
    } catch (err) {
      const detail = err && typeof err === 'object' && 'stderr' in err && err.stderr
        ? String(err.stderr).trim()
        : err instanceof Error ? err.message : String(err);
      errors.push(\`curl\${args[0] === '-4' ? ' -4' : ''}: \${detail}\`);
      try { fs.unlinkSync(dest); } catch {}
    }
  }

  try {
    await downloadWithFetch(url, dest);
    return;
  } catch (err) {
    errors.push(\`fetch: \${err instanceof Error ? err.message : String(err)}\`);
    try { fs.unlinkSync(dest); } catch {}
  }

  try {
    await execFileAsync('wget', ['-q', '--timeout=20', '--tries=2', '-O', dest, url], {
      timeout: 180000,
    });
    return;
  } catch (err) {
    const detail = err && typeof err === 'object' && 'stderr' in err && err.stderr
      ? String(err.stderr).trim()
      : err instanceof Error ? err.message : String(err);
    errors.push(\`wget: \${detail}\`);
    try { fs.unlinkSync(dest); } catch {}
  }

  throw new Error(
    [
      'Failed to download cloudflared.',
      ...errors.map((e) => \`  - \${e}\`),
      \`You can also place the binary manually at \${path.join(BIN_DIR, 'cloudflared')} and chmod +x it, or run "start fik --no-tunnel".\`,
    ].join('\\n')
  );
}

async function resolveCloudflared() {
  try {
    await execFileAsync('cloudflared', ['--version'], { timeout: 4000 });
    return 'cloudflared';
  } catch {
    // Check common user/local paths
  }
  const candidates = [
    path.join(BIN_DIR, 'cloudflared'),
    path.join(os.homedir(), '.local', 'bin', 'cloudflared'),
    '/usr/local/bin/cloudflared',
  ];
  for (const bin of candidates) {
    if (fs.existsSync(bin)) return bin;
  }

  const platform = os.platform();
  const arch = os.arch();
  let asset = '';
  if (platform === 'linux' && arch === 'x64') asset = 'cloudflared-linux-amd64';
  else if (platform === 'linux' && arch === 'arm64') asset = 'cloudflared-linux-arm64';
  else if (platform === 'darwin' && arch === 'arm64') asset = 'cloudflared-darwin-arm64.tgz';
  else if (platform === 'darwin' && arch === 'x64') asset = 'cloudflared-darwin-amd64.tgz';
  else {
    throw new Error(\`Unsupported platform (\${platform}/\${arch}). Install cloudflared manually.\`);
  }

  ensureDirs();
  const localBin = path.join(BIN_DIR, 'cloudflared');
  const downloadUrl = \`https://github.com/cloudflare/cloudflared/releases/latest/download/\${asset}\`;
  console.log('[fik] cloudflared not found. Downloading binary (~40 MB) to ~/.fik/bin/...');
  if (asset.endsWith('.tgz')) {
    const tgzPath = path.join(BIN_DIR, \`\${asset}.tmp\`);
    await downloadBinary(downloadUrl, tgzPath);
    const extractDir = fs.mkdtempSync(path.join(BIN_DIR, '.extract-'));
    try {
      const { stdout: listOut } = await execFileAsync('tar', ['-tvzf', tgzPath], { timeout: 15000 });
      const lines = listOut.split(/\\r?\\n/).filter(Boolean);
      let entryName = '';
      for (const line of lines) {
        if (!line.startsWith('-')) continue;
        const match = line.match(/\\s(\\S+)$/);
        if (!match) continue;
        const candidate = match[1];
        const parts = candidate.split('/');
        if (candidate.startsWith('/') || parts.includes('..')) continue;
        if (path.posix.basename(candidate) === 'cloudflared') {
          entryName = candidate;
          break;
        }
      }
      if (!entryName) {
        throw new Error('cloudflared binary not found in downloaded archive.');
      }
      await execFileAsync('tar', ['-xzf', tgzPath, '-C', extractDir, '--', entryName], { timeout: 30000 });
      const extractedPath = path.join(extractDir, ...entryName.split('/'));
      const lst = fs.lstatSync(extractedPath);
      if (!lst.isFile() || lst.isSymbolicLink()) {
        throw new Error('Extracted cloudflared entry is not a regular file.');
      }
      if (lst.size < 1024 * 1024 || lst.size > 200 * 1024 * 1024) {
        throw new Error(\`Extracted cloudflared binary has unexpected size (\${lst.size} bytes).\`);
      }
      fs.chmodSync(extractedPath, 0o755);
      fs.renameSync(extractedPath, localBin);
    } finally {
      try { fs.rmSync(extractDir, { recursive: true, force: true }); } catch {}
      try { fs.unlinkSync(tgzPath); } catch {}
    }
  } else {
    const tmpBin = \`\${localBin}.tmp\`;
    await downloadBinary(downloadUrl, tmpBin);
    const stat = fs.statSync(tmpBin);
    if (stat.size < 1024 * 1024) {
      try { fs.unlinkSync(tmpBin); } catch {}
      throw new Error(\`Downloaded cloudflared file is unexpectedly small (\${stat.size} bytes). Check firewall or download manually to \${localBin}.\`);
    }
    fs.chmodSync(tmpBin, 0o755);
    fs.renameSync(tmpBin, localBin);
  }
  fs.chmodSync(localBin, 0o755);
  return localBin;
}

function readLogTail(filePath, lines = 8) {
  try {
    const content = fs.readFileSync(filePath, 'utf8').trim();
    if (!content) return '';
    return content.split(/\\r?\\n/).slice(-lines).join('\\n');
  } catch {
    return '';
  }
}

async function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function startTunnelAttempt(cloudflaredBin, localPort, extraArgs, timeoutMs) {
  // Redirect stdout/stderr to a regular file (never a pipe) so cloudflared cannot
  // hit SIGPIPE/EPIPE and exit after "start fik" returns to the shell prompt.
  const logFd = fs.openSync(TUNNEL_LOG_FILE, 'w', 0o600);
  const child = spawn(
    cloudflaredBin,
    ['tunnel', '--no-autoupdate', ...extraArgs, '--url', \`http://127.0.0.1:\${localPort}\`],
    {
      stdio: ['ignore', logFd, logFd],
      detached: true,
    }
  );
  try {
    fs.closeSync(logFd);
  } catch {
    // Child holds its own duplicated descriptor
  }
  child.unref();

  const urlRegex = /https:\\/\\/[a-z0-9-]+\\.trycloudflare\\.com/i;
  const deadline = Date.now() + timeoutMs;
  let tunnelUrl = '';
  let urlSeenAt = 0;

  while (Date.now() < deadline) {
    let text = '';
    try {
      text = fs.readFileSync(TUNNEL_LOG_FILE, 'utf8');
    } catch {
      // File may still be empty
    }

    if (!tunnelUrl) {
      const match = text.match(urlRegex);
      if (match) {
        tunnelUrl = match[0];
        urlSeenAt = Date.now();
      }
    }

    if (tunnelUrl && /Registered tunnel connection/i.test(text)) {
      if (!isProcessAlive(child.pid)) {
        const tail = readLogTail(TUNNEL_LOG_FILE);
        throw new Error(\`cloudflared exited right after connecting.\${tail ? '\\n' + tail : ''}\`);
      }
      return { tunnelUrl, tunnelPid: child.pid };
    }

    if (!isProcessAlive(child.pid)) {
      const tail = readLogTail(TUNNEL_LOG_FILE);
      throw new Error(\`cloudflared exited early. Check ~/.fik/tunnel.log\${tail ? '\\n' + tail : ''}\`);
    }

    // If URL was printed and cloudflared is still alive after 15s, return it
    // (some restricted networks log registration slightly differently).
    if (tunnelUrl && Date.now() - urlSeenAt >= 15000) {
      return { tunnelUrl, tunnelPid: child.pid };
    }

    await sleepMs(150);
  }

  killPid(child.pid);
  await sleepMs(250);
  const tail = readLogTail(TUNNEL_LOG_FILE);
  throw new Error(\`Timed out waiting for Cloudflare tunnel URL. Check ~/.fik/tunnel.log\${tail ? '\\n' + tail : ''}\`);
}

async function startTunnel(cloudflaredBin, localPort) {
  try {
    return await startTunnelAttempt(cloudflaredBin, localPort, [], 30000);
  } catch (firstErr) {
    console.log('[fik] Tunnel timed out or failed on default protocol; retrying with --protocol http2...');
    try {
      return await startTunnelAttempt(cloudflaredBin, localPort, ['--protocol', 'http2'], 45000);
    } catch (secondErr) {
      const firstLine = firstErr && firstErr.message ? String(firstErr.message).split('\\n')[0] : String(firstErr);
      throw new Error(\`\${secondErr.message}\\n(First attempt: \${firstLine})\`);
    }
  }
}

async function hasCommand(cmd) {
  try {
    await execFileAsync('sh', ['-c', 'command -v "$1" >/dev/null 2>&1', '_', cmd], { timeout: 3000 });
    return true;
  } catch {
    return false;
  }
}

async function detectBackgroundMethod() {
  if (await hasCommand('tmux')) return 'tmux';
  if (await hasCommand('screen')) return 'screen';
  return 'nohup';
}

async function probeUrlStatus(url, timeoutSec = 6, bearerToken = '') {
  let lastErr = '';
  try {
    const args = ['-4', '-sS', '-o', '/dev/null', '-w', '%{http_code}', '--connect-timeout', '4', '--max-time', String(timeoutSec)];
    if (bearerToken) args.push('-K', '-');
    args.push(url);
    const stdout = await new Promise((resolve, reject) => {
      const child = execFile('curl', args, { timeout: (timeoutSec + 2) * 1000 }, (err, out, errOut) => {
        if (err) {
          const detail = errOut ? String(errOut).trim() : err.message;
          reject(new Error(detail));
        } else {
          resolve(out);
        }
      });
      if (bearerToken && child.stdin) {
        const safe = String(bearerToken).replace(/[\\r\\n"\\\\]/g, '');
        child.stdin.end(\`header = "Authorization: Bearer \${safe}"\\n\`);
      }
    });
    const code = Number(String(stdout).trim());
    if (code > 0) return { ok: code === 200, status: code, via: 'curl -4' };
  } catch (err) {
    lastErr = err instanceof Error ? err.message : String(err);
  }
  try {
    const headers = bearerToken ? { Authorization: \`Bearer \${bearerToken}\` } : undefined;
    const res = await fetch(url, { headers, signal: AbortSignal.timeout(timeoutSec * 1000) });
    return { ok: res.status === 200, status: res.status, via: 'fetch' };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, status: 0, error: lastErr || msg };
  }
}

async function probePublicHealth(tunnelUrl) {
  const healthUrl = \`\${tunnelUrl}/health\`;
  let last = { ok: false, status: 0, error: 'no attempt' };
  for (let attempt = 0; attempt < 6; attempt++) {
    last = await probeUrlStatus(healthUrl, 5);
    if (last.ok) return last;
    if (attempt < 5) await sleepMs(2000);
  }
  return last;
}

async function probePublicAuth(tunnelUrl, apiKey) {
  const mcpUrl = \`\${tunnelUrl}/mcp\`;
  let last = { ok: false, status: 0, error: 'no attempt' };
  for (let attempt = 0; attempt < 3; attempt++) {
    last = await probeUrlStatus(mcpUrl, 5, apiKey);
    if (last.ok || last.status === 401) return last;
    if (attempt < 2) await sleepMs(1500);
  }
  return last;
}

function writeBgStatus(payload) {
  try {
    ensureDirs();
    fs.writeFileSync(BG_STATUS_FILE, JSON.stringify(payload), { mode: 0o600 });
  } catch {}
}

function readBgStatus() {
  try {
    return JSON.parse(fs.readFileSync(BG_STATUS_FILE, 'utf8'));
  } catch {
    return null;
  }
}

async function launchBackground(flags) {
  ensureDirs();
  const stopped = stopExistingSession();
  if (stopped) console.log('[fik] Stopped previous session.');

  const method = await detectBackgroundMethod();
  const scriptPath = fileURLToPath(import.meta.url);
  const childArgs = [process.execPath, scriptPath, 'start', '--bg-child', '--port', String(flags.port), '--home', flags.home, '--max-lifetime', String(flags.maxLifetimeMin)];
  if (flags.readOnly) childArgs.push('--read-only');
  else childArgs.push('--allow-write');
  if (flags.noShell) childArgs.push('--no-shell');
  if (flags.noSudo) childArgs.push('--no-sudo');
  else childArgs.push('--allow-sudo');
  if (flags.noRoot) childArgs.push('--no-root');
  else childArgs.push('--allow-root');
  if (flags.noTunnel) childArgs.push('--no-tunnel');

  try { fs.writeFileSync(BG_LOG_FILE, '', { mode: 0o600 }); } catch {}
  writeBgStatus({ status: 'launching', method, startedAt: Date.now() });

  const shellWrap = 'log="$1"; shift; exec "$@" >"$log" 2>&1';
  if (method === 'tmux') {
    await execFileAsync('tmux', ['kill-session', '-t', BG_SESSION_NAME], { timeout: 3000 }).catch(() => {});
    const p = spawn('tmux', ['new-session', '-d', '-s', BG_SESSION_NAME, '--', 'sh', '-c', shellWrap, '_', BG_LOG_FILE, ...childArgs], {
      stdio: 'ignore',
      detached: true,
    });
    p.unref();
  } else if (method === 'screen') {
    await execFileAsync('screen', ['-S', BG_SESSION_NAME, '-X', 'quit'], { timeout: 3000 }).catch(() => {});
    const p = spawn('screen', ['-dmS', BG_SESSION_NAME, 'sh', '-c', shellWrap, '_', BG_LOG_FILE, ...childArgs], {
      stdio: 'ignore',
      detached: true,
    });
    p.unref();
  } else {
    const logFd = fs.openSync(BG_LOG_FILE, 'w', 0o600);
    const cmd = (await hasCommand('nohup')) ? 'nohup' : childArgs[0];
    const args = cmd === 'nohup' ? childArgs : childArgs.slice(1);
    const p = spawn(cmd, args, {
      stdio: ['ignore', logFd, logFd],
      detached: true,
    });
    try { fs.closeSync(logFd); } catch {}
    p.unref();
  }

  console.log(\`[fik] Starting in background via \${method}...\`);
  const deadline = Date.now() + 240000;
  let lastLineCount = 0;
  while (Date.now() < deadline) {
    try {
      const logLines = fs.readFileSync(BG_LOG_FILE, 'utf8').split(/\\r?\\n/).filter(Boolean);
      while (lastLineCount < logLines.length) {
        const line = logLines[lastLineCount++];
        if (line.startsWith('[fik] ') && !line.startsWith('[fik] Error:')) console.log(line);
      }
    } catch {}

    const st = readState();
    if (st && isProcessAlive(st.serverPid)) {
      st.backgroundMode = method;
      st.sessionName = method === 'nohup' ? null : BG_SESSION_NAME;
      writeState(st);
      const bgNow = readBgStatus();
      const displayState = bgNow && bgNow.uiPassword ? { ...st, uiPassword: bgNow.uiPassword } : st;
      if (bgNow && bgNow.uiPassword) {
        delete bgNow.uiPassword;
        writeBgStatus(bgNow);
      }
      printBanner(displayState);
      return;
    }

    const bg = readBgStatus();
    if (bg && bg.status === 'error') {
      throw new Error(bg.error || 'Background start failed. Check ~/.fik/bg.log');
    }
    if (bg && bg.pid && !isProcessAlive(bg.pid) && !readState()) {
      const tail = readLogTail(BG_LOG_FILE);
      throw new Error(\`Background process exited early.\${tail ? '\\n' + tail : ''}\`);
    }
    await sleepMs(200);
  }
  const tail = readLogTail(BG_LOG_FILE);
  throw new Error(\`Timed out waiting for background session.\${tail ? '\\n' + tail : ''}\`);
}

function printBanner(state) {
  const border = '--------------------------------------------------------------------';
  const mcpConfig = {
    mcpServers: {
      'fik-host': {
        type: 'http',
        url: state.mcpUrl,
        headers: {
          Authorization: \`Bearer \${state.apiKey}\`,
        },
      },
    },
  };
  console.log('');
  console.log(border);
  console.log('fik is live. Paste this into your AI agent to install the MCP:');
  console.log(border);
  console.log(\`Web UI:   \${state.uiUrl || state.tunnelUrl + '/'}  (if NXDOMAIN: use 1.1.1.1 DNS or wait ~60s)\`);
  if (state.uiPassword) {
    console.log(\`Password: \${state.uiPassword}  (expires in 5m; must change on first login, min 6 chars)\`);
  }
  console.log(\`MCP URL:  \${state.mcpUrl}\`);
  console.log(\`API URL:  \${state.apiUrl}\`);
  console.log(\`API Key:  \${state.apiKey}\`);
  console.log(\`Header:   Authorization: Bearer \${state.apiKey}\`);
  console.log(\`Mode:     \${state.mode}  |  Root: \${state.home}\`);
  const perms = state.permissions || {};
  if (isRunningAsRoot() && perms.noRoot !== false && perms.readOnly === false) {
    const drop = resolveUnprivilegedIds();
    if (!isDirWritableByIds(state.home, drop.uid, drop.gid)) {
      console.log(\`Warning:  Host root \${state.home} is not writable by \${drop.user} (fs_write/fs_patch/fs_delete will fail with EACCES). Pass --home <writable-dir> or use --read-only.\`);
    }
  }
  if (state.expiresAt) {
    console.log(\`Expires:  \${state.expiresAt}  (max session lifetime)\`);
  }
  if (state.backgroundMode) {
    console.log(\`Session:  background (\${state.backgroundMode}\${state.sessionName ? ': ' + state.sessionName : ''}) — safe to close terminal\`);
  } else {
    console.log('Session:  detached — keeps running on exit (or --background)');
  }
  console.log('');
  console.log('Agent Config (JSON):');
  console.log(JSON.stringify(mcpConfig, null, 2));
  console.log(border);
  console.log('Link expired? Just run \`start fik\` again for a new key & tunnel.');
  console.log('Stop: fik stop   |   Status: fik status   |   Help: fik help   |   Check: fik doctor');
  console.log('');
}

async function runServeDaemon(flags) {
  process.on('SIGHUP', () => {});
  const apiKey = process.env.FIK_API_KEY || flags.key || '';
  if (!apiKey) {
    throw new Error('Missing API key (expected FIK_API_KEY env or --key flag).');
  }
  const uiPassword = process.env.FIK_UI_PASSWORD || generateUiPassword();
  const nowInit = Date.now();
  const maxLifetimeMs = parseMaxLifetimeMs(flags);
  const config = {
    apiKey,
    uiPassword,
    readOnly: flags.readOnly,
    noShell: flags.noShell,
    noSudo: flags.noSudo,
    noRoot: flags.noRoot,
    home: flags.home,
  };
  const rt = {
    uiSalt: crypto.randomBytes(16).toString('hex'),
    uiPassHash: '',
    passwordChanged: false,
    adminName: '',
    startupCodeExpiresAt: nowInit + parseStartupCodeTtlMs(),
    sessionStartedAt: nowInit,
    sessionExpiresAt: nowInit + maxLifetimeMs,
    uiSessions: new Map(),
    failCount: 0,
    lockUntil: 0,
    lastFailAt: 0,
    activity: [],
    kaMode: 'off',
    kaTimer: null,
    kaPid: null,
    kaLastPingAt: null,
    kaPingCount: 0,
    port: 0,
  };
  rt.uiPassHash = hashUiPassword(rt.uiSalt, uiPassword);
  const server = createServer(config, rt);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(flags.port, '127.0.0.1', resolve);
  });
  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : flags.port;
  rt.port = actualPort;
  const shutdown = (reason) => {
    stopKeepaliveWorker(rt);
    if (reason) {
      appendAuditLog({ status: 410, durationMs: 0, method: 'SYS', pathname: '/', detail: reason, ip: '127.0.0.1' });
    }
    const st = readState();
    if (st && st.tunnelPid && st.serverPid === process.pid) {
      killPid(st.tunnelPid);
    }
    try { server.close(); } catch {}
    process.exit(0);
  };
  rt.onShutdown = shutdown;
  const lifeTimer = setTimeout(() => shutdown('max-session-lifetime-expired'), maxLifetimeMs);
  lifeTimer.unref();
  process.once('SIGTERM', () => shutdown(''));
  process.once('SIGINT', () => shutdown(''));
  process.stdout.write(JSON.stringify({
    ready: true,
    port: actualPort,
    pid: process.pid,
    keyHash: sha256Hex(apiKey),
    expiresAt: new Date(rt.sessionExpiresAt).toISOString(),
  }) + '\\n');
}

async function runStart(flags) {
  if (flags.background && !flags.bgChild) {
    await launchBackground(flags);
    return;
  }

  ensureDirs();
  if (flags.bgChild) {
    writeBgStatus({ status: 'starting', pid: process.pid });
  } else {
    const stopped = stopExistingSession();
    if (stopped) {
      console.log('[fik] Stopped previous session.');
    }
  }

  const apiKey = generateApiKey();
  const uiPassword = generateUiPassword();
  const expectedKeyHash = sha256Hex(apiKey);
  const mode = currentModeLabel(flags);
  const scriptPath = fileURLToPath(import.meta.url);
  const childArgs = [scriptPath, 'serve', '--port', String(flags.port), '--home', flags.home, '--max-lifetime', String(flags.maxLifetimeMin)];
  if (flags.readOnly) childArgs.push('--read-only');
  else childArgs.push('--allow-write');
  if (flags.noShell) childArgs.push('--no-shell');
  if (flags.noSudo) childArgs.push('--no-sudo');
  else childArgs.push('--allow-sudo');
  if (flags.noRoot) childArgs.push('--no-root');
  else childArgs.push('--allow-root');

  const serverLogFd = fs.openSync(SERVER_LOG_FILE, 'w', 0o600);
  const errLogFd = fs.openSync(LOG_FILE, 'a', 0o600);
  const serverChild = spawn(process.execPath, childArgs, {
    detached: true,
    stdio: ['ignore', serverLogFd, errLogFd],
    env: { ...process.env, FIK_API_KEY: apiKey, FIK_UI_PASSWORD: uiPassword },
  });
  try {
    fs.closeSync(serverLogFd);
    fs.closeSync(errLogFd);
  } catch {
    // Child holds its own duplicated descriptors
  }
  serverChild.unref();

  let serverInfo = null;
  const serverDeadline = Date.now() + 10000;
  while (Date.now() < serverDeadline) {
    let text = '';
    try {
      text = fs.readFileSync(SERVER_LOG_FILE, 'utf8');
    } catch {
      // Wait for first line
    }
    const nl = text.indexOf('\\n');
    if (nl >= 0) {
      serverInfo = JSON.parse(text.slice(0, nl));
      break;
    }
    if (!isProcessAlive(serverChild.pid)) {
      const tail = readLogTail(LOG_FILE);
      throw new Error(\`Server exited early. Check ~/.fik/fik.log\${tail ? '\\n' + tail : ''}\`);
    }
    await sleepMs(50);
  }
  if (!serverInfo) {
    killPid(serverChild.pid);
    throw new Error('Timed out starting local fik API/MCP server.');
  }
  if (!serverInfo.keyHash || serverInfo.keyHash !== expectedKeyHash) {
    killPid(serverInfo.pid);
    throw new Error('Local server key mismatch detected. Aborting start.');
  }
  const localAuth = await probeUrlStatus(\`http://127.0.0.1:\${serverInfo.port}/mcp\`, 4, apiKey);
  if (!localAuth.ok) {
    killPid(serverInfo.pid);
    throw new Error(\`Local /mcp auth self-check failed (\${localAuth.status ? 'HTTP ' + localAuth.status : localAuth.error}). Aborting start.\`);
  }

  console.log(\`[fik] Local API + MCP server running on http://127.0.0.1:\${serverInfo.port}\`);

  let tunnelUrl = \`http://127.0.0.1:\${serverInfo.port}\`;
  let tunnelPid = null;
  let publicHealth = 'local-only';
  if (!flags.noTunnel) {
    try {
      const cloudflaredBin = await resolveCloudflared();
      console.log('[fik] Opening temporary Cloudflare quick tunnel...');
      const tunnel = await startTunnel(cloudflaredBin, serverInfo.port);
      tunnelUrl = tunnel.tunnelUrl;
      tunnelPid = tunnel.tunnelPid;
      const check = await probePublicHealth(tunnelUrl);
      if (check.ok) {
        publicHealth = 'ok';
        console.log(\`[fik] Public health check: OK (HTTP \${check.status})\`);
        const authCheck = await probePublicAuth(tunnelUrl, apiKey);
        if (authCheck.ok) {
          console.log(\`[fik] Public auth check: OK (HTTP \${authCheck.status})\`);
        } else {
          console.log(\`[fik] Warning: Public auth check failed for \${tunnelUrl}/mcp (\${authCheck.status ? 'HTTP ' + authCheck.status : authCheck.error}). Run "fik doctor" to inspect.\`);
        }
      } else {
        publicHealth = 'unreachable';
        console.log(\`[fik] Warning: Public health check failed for \${tunnelUrl}/health (\${check.status ? 'HTTP ' + check.status : check.error}). Tunnel may still be propagating or outbound HTTPS may be blocked. Run "fik doctor" to inspect.\`);
      }
    } catch (err) {
      killPid(serverInfo.pid);
      throw err;
    }
  }

  const prevBg = flags.bgChild ? readBgStatus() : null;
  const state = {
    version: VERSION,
    serverPid: serverInfo.pid,
    tunnelPid,
    workerPid: flags.bgChild ? process.pid : null,
    backgroundMode: prevBg && prevBg.method ? prevBg.method : null,
    sessionName: prevBg && prevBg.method && prevBg.method !== 'nohup' ? BG_SESSION_NAME : null,
    port: serverInfo.port,
    home: flags.home,
    mode,
    publicHealth,
    tunnelUrl,
    uiUrl: \`\${tunnelUrl}/\`,
    uiPassword,
    uiPasswordChanged: false,
    mcpUrl: \`\${tunnelUrl}/mcp\`,
    apiUrl: \`\${tunnelUrl}/api/v1\`,
    apiKey,
    permissions: {
      readOnly: Boolean(flags.readOnly),
      noShell: Boolean(flags.noShell),
      noSudo: Boolean(flags.noSudo),
      noRoot: Boolean(flags.noRoot),
    },
    startedAt: new Date().toISOString(),
    expiresAt: serverInfo.expiresAt || new Date(Date.now() + parseMaxLifetimeMs(flags)).toISOString(),
    maxLifetimeSec: Math.floor(parseMaxLifetimeMs(flags) / 1000),
  };
  const persistedState = { ...state };
  delete persistedState.uiPassword;
  writeState(persistedState);
  const expiresAtMs = Date.parse(state.expiresAt);
  if (flags.bgChild) {
    writeBgStatus({ status: 'running', pid: process.pid, method: state.backgroundMode, uiPassword });
    await runKeepaliveLoop(serverInfo.port, true, expiresAtMs);
    return;
  }
  printBanner(state);
  if (flags.keepalive) {
    console.log('[fik] Keepalive active (silent ping every 60s, stops at max session lifetime). Press Ctrl+C to return to shell.');
    await runKeepaliveLoop(serverInfo.port, false, expiresAtMs);
  }
}

async function runKeepaliveLoop(port, silent = false, expiresAtMs = 0) {
  let stopped = false;
  let timer = null;
  let wake = null;
  const stop = () => {
    stopped = true;
    if (timer) clearTimeout(timer);
    if (wake) wake();
  };
  if (silent) {
    process.on('SIGHUP', () => {});
  }
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  while (!stopped) {
    if (expiresAtMs && Date.now() >= expiresAtMs) break;
    await new Promise((resolve) => {
      wake = resolve;
      timer = setTimeout(resolve, 60000);
    });
    if (stopped || (expiresAtMs && Date.now() >= expiresAtMs)) break;
    try {
      await fetch(\`http://127.0.0.1:\${port}/health\`, { signal: AbortSignal.timeout(5000) });
    } catch {
      // Silent keepalive — ignore transient errors
    }
    if (!silent) {
      try {
        process.stdout.write('\\0');
      } catch {
        break;
      }
    }
  }
}

async function runDoctor() {
  console.log(\`fik doctor (v\${VERSION}, node \${process.version}, \${os.platform()}/\${os.arch()})\`);
  console.log('');

  const localBin = path.join(os.homedir(), '.local', 'bin');
  const inPath = (process.env.PATH || '').split(path.delimiter).includes(localBin);
  console.log(\`[\${inPath ? 'OK' : 'WARN'}] ~/.local/bin in PATH: \${inPath ? 'yes' : 'no (add export PATH="$HOME/.local/bin:$PATH")'}\`);

  const testUrl = '${FIK_RAW_BASE}/install.sh';
  if (await hasCommand('curl')) {
    const v4 = await probeUrlStatus(testUrl, 8);
    console.log(\`[\${v4.ok ? 'OK' : 'FAIL'}] GitHub reachability (curl -4): \${v4.ok ? 'HTTP ' + v4.status : v4.error || 'HTTP ' + v4.status}\`);
    try {
      const { stdout } = await execFileAsync('curl', ['-sS', '-o', '/dev/null', '-w', '%{http_code}', '--connect-timeout', '5', '--max-time', '8', testUrl], { timeout: 10000 });
      console.log(\`[\${stdout.trim() === '200' ? 'OK' : 'WARN'}] GitHub reachability (default curl): HTTP \${stdout.trim()}\`);
    } catch (err) {
      console.log(\`[WARN] GitHub reachability (default curl): failed (use curl -4)\`);
    }
  } else {
    console.log('[WARN] curl not found');
  }

  let cfFound = '';
  for (const bin of ['cloudflared', path.join(BIN_DIR, 'cloudflared'), path.join(localBin, 'cloudflared'), '/usr/local/bin/cloudflared']) {
    try {
      const { stdout } = await execFileAsync(bin, ['--version'], { timeout: 4000 });
      cfFound = \`\${bin} (\${stdout.trim().split(/\\r?\\n/)[0]})\`;
      break;
    } catch {}
  }
  console.log(\`[\${cfFound ? 'OK' : 'WARN'}] cloudflared: \${cfFound || 'not installed yet (downloads on start fik)'}\`);

  const bgTools = [];
  for (const tool of ['tmux', 'screen', 'nohup']) {
    if (await hasCommand(tool)) bgTools.push(tool);
  }
  console.log(\`[\${bgTools.length ? 'OK' : 'WARN'}] Background tools: \${bgTools.length ? bgTools.join(', ') : 'none'}\`);

  const hasUapi = fs.existsSync('/usr/bin/uapi') || (await hasCommand('uapi'));
  console.log(\`[\${hasUapi ? 'OK' : 'INFO'}] cPanel uapi: \${hasUapi ? 'available' : 'not found (non-cPanel host)'}\`);

  const state = readState();
  if (!state) {
    console.log('[INFO] Active session: none');
    return;
  }
  const srvLive = isProcessAlive(state.serverPid);
  const tunLive = state.tunnelPid ? isProcessAlive(state.tunnelPid) : false;
  console.log(\`[\${srvLive ? 'OK' : 'FAIL'}] Local server PID \${state.serverPid}: \${srvLive ? 'running' : 'stopped'}\`);
  if (state.tunnelPid) {
    console.log(\`[\${tunLive ? 'OK' : 'FAIL'}] Tunnel PID \${state.tunnelPid}: \${tunLive ? 'running' : 'stopped'}\`);
  }
  if (state.backgroundMode) {
    console.log(\`[INFO] Background mode: \${state.backgroundMode}\${state.sessionName ? ' (' + state.sessionName + ')' : ''}\`);
  }
  if (srvLive) {
    const localCheck = await probeUrlStatus(\`http://127.0.0.1:\${state.port}/health\`, 4);
    console.log(\`[\${localCheck.ok ? 'OK' : 'FAIL'}] Local /health: \${localCheck.ok ? 'HTTP 200' : localCheck.error || 'HTTP ' + localCheck.status}\`);
    if (state.apiKey) {
      const localAuth = await probeUrlStatus(\`http://127.0.0.1:\${state.port}/mcp\`, 4, state.apiKey);
      console.log(\`[\${localAuth.ok ? 'OK' : 'FAIL'}] Local /mcp auth: \${localAuth.ok ? 'HTTP 200' : localAuth.status === 401 ? 'HTTP 401 (key mismatch — run "start fik")' : localAuth.error || 'HTTP ' + localAuth.status}\`);
    }
  }
  if (state.tunnelUrl && state.tunnelUrl.startsWith('https://')) {
    const pubCheck = await probeUrlStatus(\`\${state.tunnelUrl}/health\`, 6);
    console.log(\`[\${pubCheck.ok ? 'OK' : 'FAIL'}] Public /health: \${pubCheck.ok ? 'HTTP 200' : pubCheck.error || 'HTTP ' + pubCheck.status}\`);
    if (pubCheck.ok && state.apiKey) {
      const pubAuth = await probeUrlStatus(\`\${state.tunnelUrl}/mcp\`, 6, state.apiKey);
      console.log(\`[\${pubAuth.ok ? 'OK' : 'FAIL'}] Public /mcp auth: \${pubAuth.ok ? 'HTTP 200' : pubAuth.status === 401 ? 'HTTP 401 (proxy/tunnel rejected Authorization header)' : pubAuth.error || 'HTTP ' + pubAuth.status}\`);
    }
  }
}

function runLogs(flags) {
  const targets = {
    audit: AUDIT_LOG_FILE,
    server: SERVER_LOG_FILE,
    tunnel: TUNNEL_LOG_FILE,
    bg: BG_LOG_FILE,
    fik: LOG_FILE,
  };
  const key = flags.logTarget || 'audit';
  const filePath = targets[key];
  if (!filePath) {
    throw new Error(\`Unknown log target: \${key}. Use audit, server, tunnel, bg, or fik.\`);
  }
  if (!fs.existsSync(filePath)) {
    console.log(\`[fik] No \${key} log entries yet (\${filePath}).\`);
    return;
  }
  const content = readLogTail(filePath, flags.logLines || 50);
  if (!content) {
    console.log(\`[fik] \${key} log is empty (\${filePath}).\`);
    return;
  }
  console.log(content);
}

async function runUpdate() {
  const runtime = process.env.FIK_RUNTIME || 'node';
  const installUrl = '${FIK_RAW_BASE}/install.sh';
  console.log(\`[fik] Updating fik (runtime: \${runtime})...\`);
  const script = [
    'tmp=$(mktemp) || exit 1',
    'trap \\\'rm -f "$tmp"\\\' EXIT',
    'if command -v curl >/dev/null 2>&1; then',
    '  curl -4 -fsSL --show-error --connect-timeout 10 --max-time 60 "$1" -o "$tmp" || curl -fsSL --show-error --connect-timeout 10 --max-time 60 "$1" -o "$tmp"',
    'elif command -v wget >/dev/null 2>&1; then',
    '  wget -qO "$tmp" "$1"',
    'else',
    '  echo "[fik] Error: curl or wget is required to update." >&2',
    '  exit 1',
    'fi',
    'if command -v bash >/dev/null 2>&1; then bash "$tmp"; else sh "$tmp"; fi',
  ].join('\\n');
  await new Promise((resolve, reject) => {
    const child = spawn('sh', ['-c', script, '_', installUrl], {
      stdio: 'inherit',
      env: { ...process.env, FIK_RUNTIME: runtime },
    });
    child.on('error', reject);
    child.on('close', (code) => {
      if (code === 0) resolve();
      else reject(new Error(\`Update failed (exit code \${code}).\`));
    });
  });
  const state = readState();
  if (state && isProcessAlive(state.serverPid)) {
    console.log('[fik] Active session is still running the previous version. Run "start fik" to restart with the updated CLI.');
  }
}

function printHelp() {
  console.log(\`fik v\${VERSION} - Instant MCP + REST API bridge for your web host
Repo: ${FIK_REPO_URL}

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
  Check status anytime with "fik status" and stop it with "fik stop".
\`);
}

function removeFileIfMatches(filePath, marker) {
  try {
    if (!fs.existsSync(filePath)) return false;
    if (marker) {
      const content = fs.readFileSync(filePath, 'utf8');
      if (!content.includes(marker)) return false;
    }
    fs.unlinkSync(filePath);
    return true;
  } catch {
    return false;
  }
}

function runUninstall() {
  const hadLive = stopExistingSession();
  if (hadLive) {
    console.log('[fik] Stopped running server and tunnel.');
  }
  const binDir = path.join(os.homedir(), '.local', 'bin');
  const scriptPath = fileURLToPath(import.meta.url);
  if (fs.existsSync(FIK_DIR)) {
    fs.rmSync(FIK_DIR, { recursive: true, force: true });
    console.log(\`[fik] Removed \${FIK_DIR}\`);
  }
  if (removeFileIfMatches(path.join(binDir, 'start'), '# fik-start-shim')) {
    console.log(\`[fik] Removed \${path.join(binDir, 'start')}\`);
  }
  if (removeFileIfMatches(path.join(binDir, 'uninstall'), '# fik-uninstall-shim')) {
    console.log(\`[fik] Removed \${path.join(binDir, 'uninstall')}\`);
  }
  if (removeFileIfMatches(path.join(binDir, 'fik'), null)) {
    console.log(\`[fik] Removed \${path.join(binDir, 'fik')}\`);
  } else if (path.basename(scriptPath) === 'fik' || path.basename(scriptPath) === 'fik.mjs') {
    removeFileIfMatches(scriptPath, null);
  }
  for (const name of ['fik', 'start', 'uninstall']) {
    const linkPath = path.join('/usr/local/bin', name);
    const expectedTarget = path.join(binDir, name);
    try {
      if (fs.lstatSync(linkPath).isSymbolicLink() && fs.readlinkSync(linkPath) === expectedTarget) {
        fs.unlinkSync(linkPath);
        console.log(\`[fik] Removed \${linkPath}\`);
      }
    } catch {
      // Link absent or not owned by fik
    }
  }
  console.log('[fik] Uninstalled cleanly.');
}

async function main() {
  const { command, flags } = parseArgs(process.argv);
  if (command === 'version') {
    console.log(\`fik v\${VERSION}\`);
    return;
  }
  if (command === 'help') {
    printHelp();
    return;
  }
  if (command === 'serve') {
    await runServeDaemon(flags);
    return;
  }
  if (command === 'stop') {
    const hadLive = stopExistingSession();
    console.log(hadLive ? '[fik] Stopped running server and tunnel.' : '[fik] No active session found.');
    return;
  }
  if (command === 'uninstall') {
    runUninstall();
    return;
  }
  if (command === 'doctor') {
    await runDoctor();
    return;
  }
  if (command === 'logs') {
    runLogs(flags);
    return;
  }
  if (command === 'update') {
    await runUpdate();
    return;
  }
  if (command === 'status') {
    const state = readState();
    if (!state || !isProcessAlive(state.serverPid)) {
      console.log('[fik] Not running. Run "start fik" to spin up a new API + MCP tunnel.');
      process.exitCode = 1;
      return;
    }
    const tunnelLive = state.tunnelPid ? isProcessAlive(state.tunnelPid) : false;
    console.log(\`[fik] Running (mode: \${state.mode}, root: \${state.home})\`);
    console.log(\`      Web UI:  \${state.uiUrl || state.tunnelUrl + '/'}\`);
    console.log(\`      MCP URL: \${state.mcpUrl}\`);
    console.log(\`      API URL: \${state.apiUrl}\`);
    console.log(\`      Tunnel:  \${tunnelLive ? 'active' : state.tunnelPid ? 'down (run "start fik" to renew)' : 'local-only'}\`);
    if (state.backgroundMode) {
      console.log(\`      Session: background (\${state.backgroundMode}\${state.sessionName ? ': ' + state.sessionName : ''})\`);
    }
    console.log(\`      Started: \${state.startedAt}\`);
    if (state.expiresAt) console.log(\`      Expires: \${state.expiresAt}\`);
    if (flags.showKey) {
      console.log(\`      API Key: \${state.apiKey}\`);
    } else {
      console.log('      API Key: (hidden — pass --show-key to display)');
    }
    return;
  }
  try {
    await runStart(flags);
  } catch (err) {
    if (flags.bgChild) {
      writeBgStatus({ status: 'error', pid: process.pid, error: err instanceof Error ? err.message : String(err) });
    }
    throw err;
  }
}

main().catch((err) => {
  console.error(\`[fik] Error: \${err instanceof Error ? err.message : String(err)}\`);
  process.exit(1);
});
`;
}

export function buildStartShimScript(): string {
  return `#!/usr/bin/env sh
# fik-start-shim - lets "start fik [flags]" work directly on any host terminal.
if [ "\${1:-}" = "fik" ]; then
  shift
  exec "\${HOME}/.local/bin/fik" start "$@"
fi

if [ -x /usr/bin/start ]; then
  exec /usr/bin/start "$@"
fi

echo "Usage: start fik [--read-only] [--no-shell] [--port N] [--home DIR]"
exit 1
`;
}

export function buildUninstallShimScript(): string {
  return `#!/usr/bin/env sh
# fik-uninstall-shim - lets "uninstall fik" work directly on any host terminal.
if [ "\${1:-}" = "fik" ]; then
  shift
  exec "\${HOME}/.local/bin/fik" uninstall "$@"
fi

if [ -x /usr/bin/uninstall ]; then
  exec /usr/bin/uninstall "$@"
fi

echo "Usage: uninstall fik"
exit 1
`;
}

export function buildInstallScript(rawBase: string = FIK_RAW_BASE): string {
  const safeBase = sanitizeOrigin(rawBase) === 'https://example.com' ? FIK_RAW_BASE : rawBase.replace(/\/+$/, '');
  const baseUrl = /^https?:\/\/[a-zA-Z0-9.-]+(:\d{1,5})?(\/[a-zA-Z0-9_./-]*)?$/.test(safeBase)
    ? safeBase
    : FIK_RAW_BASE;
  const releaseBase = `${FIK_REPO_URL}/releases/latest/download`;

  return `#!/usr/bin/env bash
set -euo pipefail

HOME_DIR="\${HOME:-$(cd ~ && pwd)}"
BIN_DIR="\${HOME_DIR}/.local/bin"
BASE_URL="\${FIK_BASE_URL:-${baseUrl}}"
RELEASE_BASE="\${FIK_RELEASE_BASE:-${releaseBase}}"
FIK_RUNTIME="\${FIK_RUNTIME:-auto}"

START_URL="\${BASE_URL}/start"
UNINSTALL_URL="\${BASE_URL}/uninstall"

echo "[fik] Installer started (runtime: \${FIK_RUNTIME})..."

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
    err="\${err:+\$err; }wget failed for $url"
  fi
  if [ -z "$err" ]; then
    echo "[fik] Either curl or wget is required to install fik." >&2
  else
    echo "[fik] Download failed: \${err}" >&2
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
  if [ "\${size:-0}" -lt 500000 ]; then
    return 1
  fi
  if command -v od >/dev/null 2>&1; then
    local magic
    magic="$(od -An -tx1 -N4 "$file" 2>/dev/null | tr -d ' \\n')"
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
  url="\${RELEASE_BASE}/fik-\${go_os}-\${go_arch}"
  echo "[fik] Checking prebuilt Go binary (\${go_os}/\${go_arch})..."
  rm -f "\${TMP_DIR}/fik"
  if try_download_file "$url" "\${TMP_DIR}/fik" && is_valid_binary "\${TMP_DIR}/fik"; then
    SELECTED_RUNTIME="go (\${go_os}/\${go_arch} binary)"
    return 0
  fi
  rm -f "\${TMP_DIR}/fik"
  return 1
}

has_node18() {
  command -v node >/dev/null 2>&1 || return 1
  local major
  major="$(node -p "process.versions.node.split('.')[0]" </dev/null 2>/dev/null || echo "0")"
  [ "\${major:-0}" -ge 18 ]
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
      file_url="\${BASE_URL}/fik.mjs"
      shebang='^#!/usr/bin/env node'
      ;;
    python)
      file_url="\${BASE_URL}/fik.py"
      shebang='^#!/usr/bin/env python3'
      ;;
    ruby)
      file_url="\${BASE_URL}/fik.rb"
      shebang='^#!/usr/bin/env ruby'
      ;;
    *)
      echo "[fik] Unknown runtime: \${runtime}" >&2
      exit 1
      ;;
  esac

  echo "[fik] Downloading \${runtime} CLI from \${file_url}..."
  download_file "\${file_url}" "\${TMP_DIR}/fik"
  if ! head -n 1 "\${TMP_DIR}/fik" | grep -q "\${shebang}"; then
    echo "[fik] Downloaded file is not a valid \${runtime} fik CLI script (got HTML or unexpected response)." >&2
    echo "[fik] Check that \${file_url} is reachable and returns raw source code." >&2
    exit 1
  fi
  SELECTED_RUNTIME="\${runtime}"
}

mkdir -p "\${BIN_DIR}"
TMP_DIR="$(mktemp -d "\${BIN_DIR}/.fik-install.XXXXXX")"
trap 'rm -rf "\${TMP_DIR}"' EXIT

SELECTED_RUNTIME=""

case "\${FIK_RUNTIME}" in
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
      echo "[fik] Could not download a valid Go release binary from \${RELEASE_BASE}." >&2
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
    echo "[fik] Invalid FIK_RUNTIME='\${FIK_RUNTIME}'. Use: auto, go, node, python, or ruby." >&2
    exit 1
    ;;
esac

download_file "\${START_URL}" "\${TMP_DIR}/start"
download_file "\${UNINSTALL_URL}" "\${TMP_DIR}/uninstall"

if ! grep -q '# fik-start-shim' "\${TMP_DIR}/start"; then
  echo "[fik] Downloaded start shim is invalid from \${START_URL}." >&2
  exit 1
fi
if ! grep -q '# fik-uninstall-shim' "\${TMP_DIR}/uninstall"; then
  echo "[fik] Downloaded uninstall shim is invalid from \${UNINSTALL_URL}." >&2
  exit 1
fi

chmod 755 "\${TMP_DIR}/fik" "\${TMP_DIR}/start" "\${TMP_DIR}/uninstall"
mv -f "\${TMP_DIR}/fik" "\${BIN_DIR}/fik"
mv -f "\${TMP_DIR}/start" "\${BIN_DIR}/start"
mv -f "\${TMP_DIR}/uninstall" "\${BIN_DIR}/uninstall"

GLOBAL_LINKED=0
if [ "$(id -u)" -eq 0 ] && [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
  linked_count=0
  for name in fik start uninstall; do
    target="\${BIN_DIR}/\${name}"
    link="/usr/local/bin/\${name}"
    if [ ! -e "\${link}" ] && [ ! -L "\${link}" ]; then
      ln -s "\${target}" "\${link}"
      linked_count=$((linked_count + 1))
    elif [ -L "\${link}" ] && [ "$(readlink "\${link}" 2>/dev/null || true)" = "\${target}" ]; then
      ln -sf "\${target}" "\${link}"
      linked_count=$((linked_count + 1))
    fi
  done
  if [ "\${linked_count}" -eq 3 ]; then
    case ":\${PATH}:" in
      *":/usr/local/bin:"*) GLOBAL_LINKED=1 ;;
    esac
  fi
fi

case ":\${PATH}:" in
  *":\${BIN_DIR}:"*) ;;
  *)
    if [ "\${GLOBAL_LINKED}" -eq 1 ]; then
      echo ""
      echo "Linked fik, start, and uninstall into /usr/local/bin (ready in fresh shells and notebooks)."
    else
      for rc in "\${HOME_DIR}/.bashrc" "\${HOME_DIR}/.bash_profile" "\${HOME_DIR}/.zshrc" "\${HOME_DIR}/.profile"; do
        if [ -f "\${rc}" ] && ! grep -q '\.local/bin' "\${rc}"; then
          printf '\\nexport PATH="$HOME/.local/bin:$PATH"\\n' >> "\${rc}"
        fi
      done
      echo ""
      echo "Added ~/.local/bin to your shell profile. Run this once in your current shell:"
      echo "  export PATH=\\"\\$HOME/.local/bin:\\$PATH\\""
      echo "Or run directly (works in notebook/fresh subshells):"
      echo "  \${BIN_DIR}/start fik --background"
    fi
    ;;
esac

echo ""
echo "Installed fik (\${SELECTED_RUNTIME}) to \${BIN_DIR}/fik"
echo "Repo: ${FIK_REPO_URL}"
echo ""
echo "Start (detached):              start fik"
echo "Start (survives disconnect):   start fik --background"
echo "See all flags & descriptions:  fik help"
echo "Stop active session:           fik stop"
echo "Uninstall anytime:             uninstall fik"
`;
}

export function buildUninstallScript(): string {
  return `#!/usr/bin/env bash
set -euo pipefail

HOME_DIR="\${HOME:-$(cd ~ && pwd)}"
BIN_DIR="\${HOME_DIR}/.local/bin"
FIK_DIR="\${HOME_DIR}/.fik"

if [ -x "\${BIN_DIR}/fik" ]; then
  "\${BIN_DIR}/fik" uninstall
  exit 0
fi

if [ -f "\${FIK_DIR}/state.json" ]; then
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
    " "\${FIK_DIR}/state.json" || true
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
" "\${FIK_DIR}/state.json" || true
  fi
fi

if [ -d "\${FIK_DIR}" ]; then
  rm -rf "\${FIK_DIR}"
  echo "[fik] Removed \${FIK_DIR}"
fi

if [ -f "\${BIN_DIR}/start" ] && grep -q '# fik-start-shim' "\${BIN_DIR}/start"; then
  rm -f "\${BIN_DIR}/start"
  echo "[fik] Removed \${BIN_DIR}/start"
fi

if [ -f "\${BIN_DIR}/uninstall" ] && grep -q '# fik-uninstall-shim' "\${BIN_DIR}/uninstall"; then
  rm -f "\${BIN_DIR}/uninstall"
  echo "[fik] Removed \${BIN_DIR}/uninstall"
fi

if [ -f "\${BIN_DIR}/fik" ]; then
  rm -f "\${BIN_DIR}/fik"
  echo "[fik] Removed \${BIN_DIR}/fik"
fi

for name in fik start uninstall; do
  link="/usr/local/bin/\${name}"
  if [ -L "\${link}" ] && [ "$(readlink "\${link}" 2>/dev/null || true)" = "\${BIN_DIR}/\${name}" ]; then
    rm -f "\${link}"
    echo "[fik] Removed \${link}"
  fi
done

echo "[fik] Uninstalled cleanly."
`;
}
