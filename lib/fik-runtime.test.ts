import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { NextRequest } from 'next/server';
import { POST as mcpProxyPost } from '../app/api/mcp-proxy/route';

async function waitHealth(port: number) {
  for (let i = 0; i < 40; i++) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/health`);
      if (res.ok) return;
    } catch {
      // Server still starting
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Server on port ${port} did not become healthy`);
}

async function runRuntimeSuite(label: 'node' | 'py', cmd: string, args: string[], port: number) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), `fik-rt-${label}-`));
  const home = path.join(base, 'home');
  const root = path.join(base, 'root');
  const outside = path.join(base, 'outside');
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(root, { recursive: true });
  fs.mkdirSync(outside, { recursive: true });

  const secretPath = path.join(outside, 'secret.txt');
  fs.writeFileSync(secretPath, 'TOP_SECRET');

  fs.symlinkSync(path.join(outside, 'created_via_dangling.txt'), path.join(root, 'dangling_escape'));
  fs.symlinkSync(path.join(outside, 'newdir'), path.join(root, 'dangling_dir'));
  fs.symlinkSync(secretPath, path.join(root, 'valid_escape'));
  fs.symlinkSync(path.join(root, 'loop_b'), path.join(root, 'loop_a'));
  fs.symlinkSync(path.join(root, 'loop_a'), path.join(root, 'loop_b'));

  const key = `fik_${'b'.repeat(36)}`;
  const env = { ...process.env, HOME: home, FIK_API_KEY: key };
  const child = spawn(cmd, [...args, 'serve', '--port', String(port), '--home', root], {
    env,
    stdio: 'ignore',
    detached: false,
  });

  try {
    await waitHealth(port);
    const hdrs = { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' };
    const req = async (method: string, p: string, body?: unknown, headers = hdrs) => {
      const res = await fetch(`http://127.0.0.1:${port}${p}`, {
        method,
        headers,
        body: body !== undefined ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined,
      });
      const text = await res.text();
      let json: Record<string, unknown> | null = null;
      try {
        json = JSON.parse(text) as Record<string, unknown>;
      } catch {
        json = null;
      }
      return { status: res.status, text, json, headers: res.headers };
    };

    // Auth guard
    const unauth = await req('GET', '/api/v1/host/info', undefined, { 'Content-Type': 'application/json' });
    assert.equal(unauth.status, 401);
    const wrongKey = await req('GET', '/api/v1/host/info', undefined, {
      Authorization: 'Bearer fik_wrong',
      'Content-Type': 'application/json',
    });
    assert.equal(wrongKey.status, 401);

    // MCP 2026-07-28 discovery and protocol header
    const discover = await req('POST', '/mcp', { jsonrpc: '2.0', id: 1, method: 'server/discover', params: {} });
    assert.equal(discover.status, 200);
    assert.equal(discover.headers.get('mcp-protocol-version'), '2026-07-28');
    assert.equal((discover.json?.result as { resultType?: string })?.resultType, 'complete');

    // Symlink / broken-link / loop / traversal confinement
    for (const bad of ['dangling_escape', 'dangling_dir/file.txt', 'valid_escape', 'loop_a', '../outside/traversal.txt']) {
      const res = await req('POST', '/api/v1/fs/write', { path: bad, content: 'pwned' });
      assert.equal(res.status, 400, `${label} fs/write ${bad} returned ${res.status}`);
    }
    assert.equal(fs.existsSync(path.join(outside, 'created_via_dangling.txt')), false);
    assert.equal(fs.existsSync(path.join(outside, 'newdir')), false);
    assert.equal(fs.existsSync(path.join(outside, 'traversal.txt')), false);
    assert.equal(fs.readFileSync(secretPath, 'utf8'), 'TOP_SECRET');

    for (const bad of ['dangling_escape', 'valid_escape', 'loop_a', '../outside/secret.txt']) {
      assert.equal((await req('GET', `/api/v1/fs/read?path=${encodeURIComponent(bad)}`)).status, 400);
      assert.equal((await req('POST', '/api/v1/fs/patch', { path: bad, search: 'TOP', replace: 'BAD' })).status, 400);
    }
    assert.equal((await req('GET', '/api/v1/logs/tail?path=dangling_escape')).status, 400);

    // Non-object JSON bodies
    for (const raw of ['null', '[]', '"str"']) {
      const res = await req('POST', '/api/v1/fs/write', raw);
      assert.equal(res.status, 400);
      assert.match(res.text, /object/i);
    }

    // Negative Content-Length check on Python
    if (label === 'py') {
      const rawStatus = await new Promise<string>((resolve, reject) => {
        const sock = net.connect(port, '127.0.0.1', () => {
          sock.write(
            `POST /api/v1/fs/write HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${key}\r\nContent-Type: application/json\r\nContent-Length: -5\r\nConnection: close\r\n\r\n`
          );
        });
        let data = '';
        sock.on('data', (c) => (data += c.toString()));
        sock.on('end', () => resolve(data.split('\r\n')[0]));
        sock.on('error', reject);
      });
      assert.match(rawStatus, /400/);
    }

    // Normal CRUD round-trip
    assert.equal((await req('POST', '/api/v1/fs/write', { path: 'sub/ok.txt', content: 'hello world' })).status, 200);
    const readRes = await req('GET', '/api/v1/fs/read?path=sub/ok.txt');
    assert.equal(readRes.status, 200);
    assert.equal(readRes.json?.content, 'hello world');
    assert.equal((await req('POST', '/api/v1/fs/patch', { path: 'sub/ok.txt', search: 'world', replace: 'fik' })).status, 200);
    const searchRes = await req('GET', '/api/v1/fs/search?query=hello%20fik&content=true');
    assert.equal(searchRes.status, 200);
    assert.equal(((searchRes.json?.matches as unknown[]) || []).length, 1);
    assert.equal((await req('DELETE', '/api/v1/fs/delete', { path: 'sub', recursive: true })).status, 200);
    assert.equal((await req('DELETE', '/api/v1/fs/delete', { path: 'missing.txt' })).status, 400);
  } finally {
    try {
      child.kill('SIGTERM');
    } catch {
      // Already exited
    }
    await new Promise((r) => setTimeout(r, 150));
    fs.rmSync(base, { recursive: true, force: true });
  }
}

test('fik.mjs enforces auth, MCP 2026-07-28, confinement, and JSON validation', async () => {
  await runRuntimeSuite('node', process.execPath, ['fik.mjs'], 19141);
});

test('fik.py enforces auth, MCP 2026-07-28, confinement, and negative Content-Length', async () => {
  await runRuntimeSuite('py', 'python3', ['fik.py'], 19142);
});

async function runWebUiSuite(label: 'node' | 'py', cmd: string, args: string[], port: number) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), `fik-ui-${label}-`));
  const home = path.join(base, 'home');
  const root = path.join(base, 'root');
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(root, { recursive: true });

  const key = `fik_${'c'.repeat(36)}`;
  const initialPw = '482910';
  const env = { ...process.env, HOME: home, FIK_API_KEY: key, FIK_UI_PASSWORD: initialPw };
  const child = spawn(cmd, [...args, 'serve', '--port', String(port), '--home', root], {
    env,
    stdio: 'ignore',
    detached: false,
  });

  try {
    await waitHealth(port);
    const req = async (method: string, p: string, body?: unknown, headers: Record<string, string> = {}) => {
      const res = await fetch(`http://127.0.0.1:${port}${p}`, {
        method,
        headers: {
          ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
          ...headers,
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const text = await res.text();
      let json: Record<string, unknown> | null = null;
      try {
        json = JSON.parse(text) as Record<string, unknown>;
      } catch {
        json = null;
      }
      return { status: res.status, text, json, headers: res.headers };
    };

    // Web UI HTML + security headers
    const uiPage = await req('GET', '/');
    assert.equal(uiPage.status, 200);
    assert.ok(uiPage.headers.get('content-security-policy'), `${label} missing CSP`);
    assert.equal(uiPage.headers.get('x-frame-options'), 'DENY');
    assert.equal(uiPage.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(uiPage.headers.get('referrer-policy'), 'no-referrer');
    assert.ok(uiPage.text.includes('fik'), `${label} Web UI HTML missing fik`);

    // Unauthenticated access rejected
    assert.equal((await req('GET', '/ui/api/state')).status, 401);
    assert.equal((await req('GET', '/ui/api/logs')).status, 401);

    // Rate limit after 5 failed logins (using a distinct spoofed IP header so valid login below uses 127.0.0.1)
    for (let i = 0; i < 5; i++) {
      const fail = await req('POST', '/ui/api/login', { password: 'wrong' }, { 'X-Forwarded-For': '203.0.113.9' });
      assert.equal(fail.status, 401);
    }
    const limited = await req('POST', '/ui/api/login', { password: initialPw }, { 'X-Forwarded-For': '203.0.113.9' });
    assert.equal(limited.status, 429);
    assert.ok(limited.headers.get('retry-after'));

    // Valid login sets cookie and returns CSRF token
    const login = await req('POST', '/ui/api/login', { password: initialPw });
    assert.equal(login.status, 200);
    const setCookie = login.headers.get('set-cookie') || '';
    assert.match(setCookie, /fik_ui=[0-9a-f]+/i);
    assert.match(setCookie, /HttpOnly/i);
    assert.match(setCookie, /SameSite=Strict/i);
    const cookie = setCookie.split(';')[0];
    let csrf = String(login.json?.csrf || '');
    assert.ok(csrf.length > 0);

    // CSRF required on authenticated POST
    assert.equal((await req('POST', '/ui/api/permissions', { noSudo: true }, { Cookie: cookie })).status, 403);

    // Password change validation + rotation
    const shortPw = await req('POST', '/ui/api/password', { currentPassword: initialPw, newPassword: '123' }, { Cookie: cookie, 'X-FIK-CSRF': csrf });
    assert.equal(shortPw.status, 400);
    const changed = await req('POST', '/ui/api/password', { currentPassword: initialPw, newPassword: 'custom-password-1' }, { Cookie: cookie, 'X-FIK-CSRF': csrf });
    assert.equal(changed.status, 200);
    csrf = String(changed.json?.csrf || '');
    assert.equal((await req('POST', '/ui/api/login', { password: initialPw })).status, 401);
    const relogin = await req('POST', '/ui/api/login', { password: 'custom-password-1' });
    assert.equal(relogin.status, 200);
    const activeCookie = (relogin.headers.get('set-cookie') || '').split(';')[0];
    csrf = String(relogin.json?.csrf || '');

    const uiHdrs = { Cookie: activeCookie, 'X-FIK-CSRF': csrf };
    const apiHdrs = { Authorization: `Bearer ${key}` };

    // Live toggle noSudo
    assert.equal((await req('POST', '/ui/api/permissions', { noSudo: true, noRoot: false, noShell: false, readOnly: false }, uiHdrs)).status, 200);
    const okEcho = await req('POST', '/api/v1/shell/exec', { command: 'echo ok' }, apiHdrs);
    assert.equal(okEcho.status, 200);
    const blockedSudo = await req('POST', '/api/v1/shell/exec', { command: 'sudo id' }, apiHdrs);
    assert.equal(blockedSudo.status, 400);
    assert.match(blockedSudo.text, /no-sudo/i);

    // Live toggle noRoot
    assert.equal((await req('POST', '/ui/api/permissions', { noRoot: true }, uiHdrs)).status, 200);
    const blockedEtc = await req('POST', '/api/v1/shell/exec', { command: 'cat /etc/passwd' }, apiHdrs);
    assert.equal(blockedEtc.status, 400);
    assert.match(blockedEtc.text, /no-root/i);
    const blockedChown = await req('POST', '/api/v1/shell/exec', { command: 'chown nobody file' }, apiHdrs);
    assert.equal(blockedChown.status, 400);
    assert.equal((await req('POST', '/api/v1/shell/exec', { command: 'echo ok' }, apiHdrs)).status, 200);

    // Live toggle noShell
    assert.equal((await req('POST', '/ui/api/permissions', { noShell: true }, uiHdrs)).status, 200);
    assert.equal((await req('POST', '/api/v1/shell/exec', { command: 'echo ok' }, apiHdrs)).status, 400);

    // Live toggle readOnly
    assert.equal((await req('POST', '/ui/api/permissions', { readOnly: true }, uiHdrs)).status, 200);
    assert.equal((await req('POST', '/api/v1/fs/write', { path: 'x.txt', content: 'hi' }, apiHdrs)).status, 400);
    assert.equal((await req('POST', '/api/v1/shell/exec', { command: 'echo ok' }, apiHdrs)).status, 400);

    // Keepalive ping on / off
    const pingOn = await req('POST', '/ui/api/keepalive', { mode: 'ping' }, uiHdrs);
    assert.equal(pingOn.status, 200);
    const ka = pingOn.json?.keepalive as { mode?: string; pingCount?: number; lastPingAt?: string };
    assert.equal(ka?.mode, 'ping');
    assert.ok((ka?.pingCount || 0) >= 1, `${label} expected pingCount >= 1`);
    assert.ok(Boolean(ka?.lastPingAt), `${label} expected lastPingAt`);
    const pingOff = await req('POST', '/ui/api/keepalive', { mode: 'off' }, uiHdrs);
    assert.equal(pingOff.status, 200);
    assert.equal((pingOff.json?.keepalive as { mode?: string })?.mode, 'off');

    // Incoming request & command log captures exact date, command, and blocked reason
    const logs = await req('GET', '/ui/api/logs?limit=50', undefined, { Cookie: activeCookie });
    assert.equal(logs.status, 200);
    const entries = (logs.json?.entries as Array<Record<string, unknown>>) || [];
    assert.ok(entries.length >= 4);
    for (const e of entries) {
      assert.match(String(e.time || ''), /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/);
    }
    assert.ok(entries.some((e) => String(e.command || '').includes('echo ok')));
    assert.ok(entries.some((e) => String(e.command || '').includes('sudo id') && e.blocked === true && /no-sudo/i.test(String(e.error || ''))));
    assert.ok(!logs.text.includes(key) && !logs.text.includes('custom-password-1') && !logs.text.includes(initialPw));
  } finally {
    try {
      child.kill('SIGTERM');
    } catch {
      // Already exited
    }
    await new Promise((r) => setTimeout(r, 150));
    fs.rmSync(base, { recursive: true, force: true });
  }
}

test('fik.mjs Web UI enforces auth, rate limit, CSRF, live permissions, keepalive, and audit logs', async () => {
  await runWebUiSuite('node', process.execPath, ['fik.mjs'], 19143);
});

test('fik.py Web UI enforces auth, rate limit, CSRF, live permissions, keepalive, and audit logs', async () => {
  await runWebUiSuite('py', 'python3', ['fik.py'], 19144);
});

test('fik.mjs and fik.py start --no-tunnel never persist plaintext uiPassword in state.json', () => {
  for (const [label, cmd, args] of [
    ['node', process.execPath, ['fik.mjs']],
    ['py', 'python3', ['fik.py']],
  ] as const) {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), `fik-start-${label}-`));
    try {
      const out = execFileSync(cmd, [...args, 'start', '--no-tunnel'], {
        env: { ...process.env, HOME: tmpHome },
        encoding: 'utf8',
      });
      const pwMatch = out.match(/Password:\s+(\d{6})/);
      assert.ok(pwMatch, `${label} banner missing 6-digit password`);
      const stRaw = fs.readFileSync(path.join(tmpHome, '.fik', 'state.json'), 'utf8');
      const st = JSON.parse(stRaw) as Record<string, unknown>;
      assert.equal('uiPassword' in st, false, `${label} persisted uiPassword in state.json`);
      assert.equal(stRaw.includes(pwMatch[1]), false, `${label} leaked password value into state.json`);
    } finally {
      try {
        execFileSync(cmd, [...args, 'stop'], { env: { ...process.env, HOME: tmpHome }, stdio: 'ignore' });
      } catch {
        // Ignore cleanup errors
      }
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  }
});

test('mcp-proxy rejects non-object JSON and oversized multi-byte UTF-8 payloads', async () => {
  for (const raw of ['null', '[]', '"text"']) {
    const req = new NextRequest('http://localhost:3000/api/mcp-proxy', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: raw,
    });
    const res = await mcpProxyPost(req);
    assert.equal(res.status, 400);
  }

  // 12,000 emoji = 48,000 UTF-8 bytes (> 32 KB) even though JS string length is 24,000 (< 32,768)
  const bigUtf8 = JSON.stringify({ url: 'https://abc.trycloudflare.com/mcp', apiKey: 'fik_x', payload: { jsonrpc: '2.0', pad: '😀'.repeat(12000) } });
  assert.ok(bigUtf8.length < 32 * 1024);
  assert.ok(Buffer.byteLength(bigUtf8, 'utf8') > 32 * 1024);
  const req = new NextRequest('http://localhost:3000/api/mcp-proxy', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: bigUtf8,
  });
  const res = await mcpProxyPost(req);
  assert.equal(res.status, 413);
});

test('tar validation logic accepts only safe regular cloudflared entry', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'fik-tar-node-'));
  try {
    const stage = path.join(tmp, 'stage');
    const extractDir = path.join(tmp, 'extract');
    fs.mkdirSync(path.join(stage, 'nested'), { recursive: true });
    fs.mkdirSync(extractDir, { recursive: true });
    fs.writeFileSync(path.join(stage, 'nested', 'cloudflared'), Buffer.alloc(1024 * 1024 + 8, 'X'));
    fs.symlinkSync('/etc/passwd', path.join(stage, 'cloudflared'));
    const tgz = path.join(tmp, 'archive.tgz');
    execFileSync('tar', ['-czf', tgz, '-C', stage, 'cloudflared', 'nested/cloudflared']);

    const listOut = execFileSync('tar', ['-tvzf', tgz], { encoding: 'utf8' });
    let entryName = '';
    for (const line of listOut.split(/\r?\n/).filter(Boolean)) {
      if (!line.startsWith('-')) continue;
      const match = line.match(/\s(\S+)$/);
      if (!match) continue;
      const candidate = match[1];
      const parts = candidate.split('/');
      if (candidate.startsWith('/') || parts.includes('..')) continue;
      if (path.posix.basename(candidate) === 'cloudflared') {
        entryName = candidate;
        break;
      }
    }
    assert.equal(entryName, 'nested/cloudflared');
    execFileSync('tar', ['-xzf', tgz, '-C', extractDir, '--', entryName]);
    const extracted = path.join(extractDir, ...entryName.split('/'));
    const lst = fs.lstatSync(extracted);
    assert.ok(lst.isFile() && !lst.isSymbolicLink() && lst.size >= 1024 * 1024);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
