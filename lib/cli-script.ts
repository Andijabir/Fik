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
import { spawn, execFile } from 'node:child_process';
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
const MAX_BODY_BYTES = 1024 * 1024;
const MAX_READ_BYTES = 512 * 1024;
const MAX_SHELL_OUTPUT = 128 * 1024;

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

function stopExistingSession() {
  const state = readState();
  if (!state) return false;
  const hadLive = isProcessAlive(state.tunnelPid) || isProcessAlive(state.serverPid);
  killPid(state.tunnelPid);
  killPid(state.serverPid);
  try {
    fs.unlinkSync(STATE_FILE);
  } catch {
    // Already removed
  }
  return hadLive;
}

function parseArgs(argv) {
  const args = argv.slice(2);
  let command = 'start';
  const flags = {
    readOnly: false,
    noShell: false,
    noTunnel: false,
    showKey: false,
    port: 0,
    home: os.homedir(),
    daemon: false,
    key: '',
  };

  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === 'start' || token === 'stop' || token === 'status' || token === 'restart' || token === 'uninstall' || token === 'help' || token === 'serve' || token === 'version') {
      command = token;
      continue;
    }
    if (token === 'fik') {
      // Support calling "fik start fik" harmlessly
      continue;
    }
    if (token === '--read-only') flags.readOnly = true;
    else if (token === '--no-shell') flags.noShell = true;
    else if (token === '--no-tunnel') flags.noTunnel = true;
    else if (token === '--show-key') flags.showKey = true;
    else if (token === '--daemon') flags.daemon = true;
    else if (token === '--port' && args[i + 1]) {
      const p = Number(args[++i]);
      if (!Number.isInteger(p) || p < 0 || p > 65535) {
        throw new Error('Invalid --port value. Use 0-65535.');
      }
      flags.port = p;
    } else if (token === '--home' && args[i + 1]) {
      flags.home = path.resolve(args[++i]);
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

  return { command, flags };
}

function sha256(str) {
  return crypto.createHash('sha256').update(String(str), 'utf8').digest();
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
    throw new Error('Path escapes the configured host root directory.');
  }

  // Verify symlinks for existing paths or nearest existing parent directory
  let probe = candidate;
  while (!fs.existsSync(probe)) {
    const parent = path.dirname(probe);
    if (parent === probe) break;
    probe = parent;
  }
  if (fs.existsSync(probe)) {
    const realProbe = fs.realpathSync(probe);
    if (realProbe !== realRoot && !realProbe.startsWith(realRoot + path.sep)) {
      throw new Error('Symlink escapes the configured host root directory.');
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
        resolve(JSON.parse(raw));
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
        description: 'Create or overwrite a UTF-8 file inside the confined host root.',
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
    mode: config.readOnly ? 'read-only' : config.noShell ? 'no-shell' : 'full',
    disk,
  };
}

function runFsList(config, relPath = '.') {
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
  const { realRoot, target } = resolveConfinedPath(config.home, relPath);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, content, 'utf8');
  return {
    ok: true,
    path: path.relative(realRoot, target),
    bytesWritten: Buffer.byteLength(content, 'utf8'),
  };
}

function runFsDelete(config, relPath, recursive = false) {
  if (config.readOnly) throw new Error('Server is running in --read-only mode.');
  if (typeof relPath !== 'string' || !relPath.trim()) {
    throw new Error('Missing required "path" string.');
  }
  const { realRoot, target } = resolveConfinedPath(config.home, relPath);
  if (target === realRoot) {
    throw new Error('Refusing to delete the configured host root directory.');
  }
  if (!fs.existsSync(target)) {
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
  const { stdout, stderr } = await execFileAsync(uapiBin, argv, {
    timeout: 20000,
    maxBuffer: MAX_SHELL_OUTPUT,
    cwd: config.home,
  });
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
  const { target: cwd } = resolveConfinedPath(config.home, relCwd);
  const clampedTimeout = Math.min(Math.max(Number(timeoutMs) || 30000, 1000), 60000);

  return new Promise((resolve) => {
    const child = spawn('/bin/sh', ['-c', command], {
      cwd,
      shell: false,
      env: {
        ...process.env,
        HOME: config.home,
      },
    });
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
    case 'fs_list':
      return runFsList(config, args.path);
    case 'fs_read':
      return runFsRead(config, args.path);
    case 'fs_write':
      return runFsWrite(config, args.path, args.content);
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

async function handleMcpRpc(config, payload) {
  if (!payload || typeof payload !== 'object' || payload.jsonrpc !== '2.0') {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request.' } };
  }
  const { id = null, method, params = {} } = payload;

  try {
    if (method === 'initialize') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: '2025-03-26',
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

function createServer(config) {
  return http.createServer(async (req, res) => {
    const parsedUrl = new URL(req.url || '/', 'http://127.0.0.1');
    const pathname = parsedUrl.pathname;

    if (pathname === '/health' && req.method === 'GET') {
      return sendJson(res, 200, { ok: true, service: 'fik' });
    }

    if (!verifyBearer(req, config.apiKey)) {
      return sendJson(res, 401, { error: 'Unauthorized. Provide Authorization: Bearer <api_key>.' });
    }

    try {
      if (pathname === '/mcp') {
        if (req.method === 'GET') {
          return sendJson(res, 200, {
            name: 'fik-host',
            version: VERSION,
            transport: 'streamable-http',
            tools: getToolDefinitions(config).map((t) => t.name),
          });
        }
        if (req.method === 'POST') {
          const body = await readJsonBody(req);
          const reply = await handleMcpRpc(config, body);
          if (reply === null) {
            res.writeHead(204);
            res.end();
            return;
          }
          return sendJson(res, 200, reply);
        }
        return sendJson(res, 405, { error: 'Use POST for MCP JSON-RPC requests.' });
      }

      if (pathname === '/api/v1/host/info' && req.method === 'GET') {
        return sendJson(res, 200, await runHostInfo(config));
      }
      if (pathname === '/api/v1/fs/list' && req.method === 'GET') {
        return sendJson(res, 200, runFsList(config, parsedUrl.searchParams.get('path') || '.'));
      }
      if (pathname === '/api/v1/fs/read' && req.method === 'GET') {
        return sendJson(res, 200, runFsRead(config, parsedUrl.searchParams.get('path') || ''));
      }
      if (pathname === '/api/v1/fs/write' && req.method === 'POST') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, runFsWrite(config, body.path, body.content));
      }
      if (pathname === '/api/v1/fs/delete' && req.method === 'DELETE') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, runFsDelete(config, body.path || parsedUrl.searchParams.get('path'), body.recursive));
      }
      if (pathname === '/api/v1/cpanel/uapi' && req.method === 'POST') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, await runCpanelUapi(config, body.module, body.func, body.args));
      }
      if (pathname === '/api/v1/shell/exec' && req.method === 'POST') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, await runShellExec(config, body.command, body.cwd, body.timeoutMs));
      }

      return sendJson(res, 404, { error: 'Not found.' });
    } catch (err) {
      return sendJson(res, 400, { error: err instanceof Error ? err.message : String(err) });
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

  try {
    await downloadWithFetch(url, dest);
    return;
  } catch (err) {
    errors.push(\`fetch: \${err instanceof Error ? err.message : String(err)}\`);
    try { fs.unlinkSync(dest); } catch {}
  }

  try {
    await execFileAsync('curl', ['-fL', '--show-error', '--connect-timeout', '20', '--retry', '2', url, '-o', dest], {
      timeout: 180000,
    });
    return;
  } catch (err) {
    const detail = err && typeof err === 'object' && 'stderr' in err && err.stderr
      ? String(err.stderr).trim()
      : err instanceof Error ? err.message : String(err);
    errors.push(\`curl: \${detail}\`);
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
    try {
      await execFileAsync('tar', ['-xzf', tgzPath, '-C', BIN_DIR], { timeout: 30000 });
    } finally {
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

async function startTunnel(cloudflaredBin, localPort) {
  // Redirect stdout/stderr to a regular file (never a pipe) so cloudflared cannot
  // hit SIGPIPE/EPIPE and exit after "start fik" returns to the shell prompt.
  const logFd = fs.openSync(TUNNEL_LOG_FILE, 'w', 0o600);
  const child = spawn(
    cloudflaredBin,
    ['tunnel', '--no-autoupdate', '--url', \`http://127.0.0.1:\${localPort}\`],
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
  const deadline = Date.now() + 40000;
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
  const tail = readLogTail(TUNNEL_LOG_FILE);
  throw new Error(\`Timed out waiting for Cloudflare tunnel URL. Check ~/.fik/tunnel.log\${tail ? '\\n' + tail : ''}\`);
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
  console.log(\`MCP URL:  \${state.mcpUrl}\`);
  console.log(\`API URL:  \${state.apiUrl}\`);
  console.log(\`API Key:  \${state.apiKey}\`);
  console.log(\`Header:   Authorization: Bearer \${state.apiKey}\`);
  console.log(\`Mode:     \${state.mode}  |  Root: \${state.home}\`);
  console.log('');
  console.log('Agent Config (JSON):');
  console.log(JSON.stringify(mcpConfig, null, 2));
  console.log(border);
  console.log('Link expired? Just run \`start fik\` again for a new key & tunnel.');
  console.log('Stop anytime with: fik stop   |   Check status with: fik status');
  console.log('');
}

async function runServeDaemon(flags) {
  const apiKey = flags.key || \`fik_\${crypto.randomBytes(24).toString('base64url')}\`;
  const config = {
    apiKey,
    readOnly: flags.readOnly,
    noShell: flags.noShell,
    home: flags.home,
  };
  const server = createServer(config);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(flags.port, '127.0.0.1', resolve);
  });
  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : flags.port;
  process.stdout.write(JSON.stringify({ ready: true, port: actualPort, pid: process.pid }) + '\\n');
}

async function runStart(flags) {
  ensureDirs();
  const stopped = stopExistingSession();
  if (stopped) {
    console.log('[fik] Stopped previous session.');
  }

  const apiKey = \`fik_\${crypto.randomBytes(24).toString('base64url')}\`;
  const mode = flags.readOnly ? 'read-only' : flags.noShell ? 'no-shell' : 'full';
  const scriptPath = fileURLToPath(import.meta.url);
  const childArgs = [scriptPath, 'serve', '--port', String(flags.port), '--home', flags.home, '--key', apiKey];
  if (flags.readOnly) childArgs.push('--read-only');
  if (flags.noShell) childArgs.push('--no-shell');

  const serverLogFd = fs.openSync(SERVER_LOG_FILE, 'w', 0o600);
  const errLogFd = fs.openSync(LOG_FILE, 'a', 0o600);
  const serverChild = spawn(process.execPath, childArgs, {
    detached: true,
    stdio: ['ignore', serverLogFd, errLogFd],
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

  console.log(\`[fik] Local API + MCP server running on http://127.0.0.1:\${serverInfo.port}\`);

  let tunnelUrl = \`http://127.0.0.1:\${serverInfo.port}\`;
  let tunnelPid = null;
  if (!flags.noTunnel) {
    try {
      const cloudflaredBin = await resolveCloudflared();
      console.log('[fik] Opening temporary Cloudflare quick tunnel...');
      const tunnel = await startTunnel(cloudflaredBin, serverInfo.port);
      tunnelUrl = tunnel.tunnelUrl;
      tunnelPid = tunnel.tunnelPid;
    } catch (err) {
      killPid(serverInfo.pid);
      throw err;
    }
  }

  const state = {
    version: VERSION,
    serverPid: serverInfo.pid,
    tunnelPid,
    port: serverInfo.port,
    home: flags.home,
    mode,
    tunnelUrl,
    mcpUrl: \`\${tunnelUrl}/mcp\`,
    apiUrl: \`\${tunnelUrl}/api/v1\`,
    apiKey,
    startedAt: new Date().toISOString(),
  };
  writeState(state);
  printBanner(state);
}

function printHelp() {
  console.log(\`fik v\${VERSION} - Instant MCP + REST API bridge for your web host
Repo: ${FIK_REPO_URL}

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
  --no-tunnel             Run local API + MCP server without Cloudflare Tunnel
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
  if (command === 'status') {
    const state = readState();
    if (!state || !isProcessAlive(state.serverPid)) {
      console.log('[fik] Not running. Run "start fik" to spin up a new API + MCP tunnel.');
      process.exitCode = 1;
      return;
    }
    const tunnelLive = state.tunnelPid ? isProcessAlive(state.tunnelPid) : false;
    console.log(\`[fik] Running (mode: \${state.mode}, root: \${state.home})\`);
    console.log(\`      MCP URL: \${state.mcpUrl}\`);
    console.log(\`      API URL: \${state.apiUrl}\`);
    console.log(\`      Tunnel:  \${tunnelLive ? 'active' : state.tunnelPid ? 'down (run "start fik" to renew)' : 'local-only'}\`);
    console.log(\`      Started: \${state.startedAt}\`);
    if (flags.showKey) {
      console.log(\`      API Key: \${state.apiKey}\`);
    } else {
      console.log('      API Key: (hidden — pass --show-key to display)');
    }
    return;
  }
  await runStart(flags);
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
    if curl -fsSL --connect-timeout 10 --max-time 45 "$url" -o "$dest" </dev/null; then
      return 0
    fi
    if curl -4 -fSL --show-error --connect-timeout 10 --max-time 45 "$url" -o "$dest" </dev/null; then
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
    curl -fsSL --connect-timeout 5 --max-time 15 "$url" -o "$dest" </dev/null 2>/dev/null && return 0
    curl -4 -fsSL --connect-timeout 5 --max-time 15 "$url" -o "$dest" </dev/null 2>/dev/null && return 0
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

case ":\${PATH}:" in
  *":\${BIN_DIR}:"*) ;;
  *)
    for rc in "\${HOME_DIR}/.bashrc" "\${HOME_DIR}/.bash_profile" "\${HOME_DIR}/.zshrc" "\${HOME_DIR}/.profile"; do
      if [ -f "\${rc}" ] && ! grep -q '\.local/bin' "\${rc}"; then
        printf '\\nexport PATH="$HOME/.local/bin:$PATH"\\n' >> "\${rc}"
      fi
    done
    echo ""
    echo "Added ~/.local/bin to your shell profile. Run this once in your current shell:"
    echo "  export PATH=\\"\\$HOME/.local/bin:\\$PATH\\""
    ;;
esac

echo ""
echo "Installed fik (\${SELECTED_RUNTIME}) to \${BIN_DIR}/fik"
echo "Repo: ${FIK_REPO_URL}"
echo ""
echo "Start (or renew tunnel):  start fik"
echo "Stop active session:      fik stop"
echo "Uninstall anytime:        uninstall fik"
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

echo "[fik] Uninstalled cleanly."
`;
}
