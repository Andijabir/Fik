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
  const child = spawn(cmd, [...args, 'serve', '--port', String(port), '--home', root, '--allow-write', '--allow-root'], {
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

    // cpanel_uapi returns a clear non-cPanel error when uapi binary is unavailable
    if (!fs.existsSync('/usr/bin/uapi')) {
      const uapiRes = await req('POST', '/api/v1/cpanel/uapi', { module: 'DomainInfo', func: 'list_domains' });
      assert.equal(uapiRes.status, 400);
      assert.match(uapiRes.text, /not available/i);
      assert.match(uapiRes.text, /not a cPanel/i);
      assert.doesNotMatch(uapiRes.text, /ENOENT/);
    }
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
  const child = spawn(cmd, [...args, 'serve', '--port', String(port), '--home', root, '--allow-write', '--allow-sudo', '--allow-root'], {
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
    assert.equal((await req('POST', '/ui/api/logs/clear')).status, 401);
    assert.equal((await req('POST', '/ui/api/stop')).status, 401);

    // Agent API key must NEVER access /ui/api/* or log in as password
    for (const [m, p, b] of [
      ['POST', '/ui/api/login', { password: key }],
      ['GET', '/ui/api/state', undefined],
      ['GET', '/ui/api/logs', undefined],
      ['POST', '/ui/api/logs/clear', undefined],
      ['POST', '/ui/api/stop', undefined],
      ['POST', '/ui/api/permissions', { readOnly: false }],
      ['POST', '/ui/api/password', { currentPassword: initialPw, newPassword: 'agent-hijack-password' }],
      ['POST', '/ui/api/keepalive', { mode: 'ping' }],
    ] as const) {
      const rBearer = await req(m, p, b, { Authorization: `Bearer ${key}` });
      assert.equal(rBearer.status, 403, `${label} Bearer API key allowed on ${m} ${p}: ${rBearer.status}`);
      const rAlt = await req(m, p, b, { 'X-Api-Key': key });
      assert.equal(rAlt.status, 403, `${label} X-Api-Key allowed on ${m} ${p}: ${rAlt.status}`);
    }
    assert.equal((await req('POST', '/ui/api/login', { password: key })).status, 401);

    // Valid login with startup code sets cookie, CSRF, and mustChangePassword=true
    const login = await req('POST', '/ui/api/login', { password: initialPw });
    assert.equal(login.status, 200);
    assert.equal(login.json?.mustChangePassword, true);
    const setCookie = login.headers.get('set-cookie') || '';
    assert.match(setCookie, /fik_ui=[0-9a-f]+/i);
    assert.match(setCookie, /HttpOnly/i);
    assert.match(setCookie, /SameSite=Strict/i);
    const cookie = setCookie.split(';')[0];
    let csrf = String(login.json?.csrf || '');
    assert.ok(csrf.length > 0);

    // Even WITH a valid session cookie, presenting agent API key must return 403
    assert.equal((await req('POST', '/ui/api/permissions', { readOnly: false }, { Cookie: cookie, 'X-FIK-CSRF': csrf, Authorization: `Bearer ${key}` })).status, 403);
    assert.equal((await req('POST', '/ui/api/password', { currentPassword: initialPw, newPassword: 'agent-hijack-password' }, { Cookie: cookie, 'X-FIK-CSRF': csrf, 'X-Api-Key': key })).status, 403);

    // Forced password change gate blocks controls and logs until changed
    assert.equal((await req('GET', '/ui/api/state', undefined, { Cookie: cookie })).status, 200);
    assert.equal((await req('GET', '/ui/api/logs', undefined, { Cookie: cookie })).status, 403);
    assert.equal((await req('POST', '/ui/api/logs/clear', undefined, { Cookie: cookie, 'X-FIK-CSRF': csrf })).status, 403);
    assert.equal((await req('POST', '/ui/api/stop', undefined, { Cookie: cookie, 'X-FIK-CSRF': csrf })).status, 403);
    assert.equal((await req('POST', '/ui/api/permissions', { noSudo: true }, { Cookie: cookie, 'X-FIK-CSRF': csrf })).status, 403);
    assert.equal((await req('POST', '/ui/api/keepalive', { mode: 'ping' }, { Cookie: cookie, 'X-FIK-CSRF': csrf })).status, 403);

    // CSRF required on authenticated POST
    assert.equal((await req('POST', '/ui/api/password', { currentPassword: initialPw, newPassword: 'custom-password-1' }, { Cookie: cookie })).status, 403);

    // Password policy enforces minimum 6 characters
    const shortPw = await req('POST', '/ui/api/password', { currentPassword: initialPw, newPassword: '12345' }, { Cookie: cookie, 'X-FIK-CSRF': csrf });
    assert.equal(shortPw.status, 400);
    const exactSix = await req('POST', '/ui/api/password', { currentPassword: initialPw, newPassword: '654321' }, { Cookie: cookie, 'X-FIK-CSRF': csrf });
    assert.equal(exactSix.status, 200);
    assert.equal(exactSix.json?.mustChangePassword, false);
    csrf = String(exactSix.json?.csrf || '');
    assert.equal((await req('POST', '/ui/api/login', { password: initialPw })).status, 401);
    const relogin = await req('POST', '/ui/api/login', { password: '654321' });
    assert.equal(relogin.status, 200);
    assert.equal(relogin.json?.mustChangePassword, false);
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

    // Keepalive ping on / off must never extend expiresAt
    const stateBefore = await req('GET', '/ui/api/state', undefined, { Cookie: activeCookie });
    const expBefore = String(stateBefore.json?.expiresAt || '');
    assert.ok(expBefore.length > 0, `${label} missing expiresAt in /ui/api/state`);
    const pingOn = await req('POST', '/ui/api/keepalive', { mode: 'ping' }, uiHdrs);
    assert.equal(pingOn.status, 200);
    assert.equal(String(pingOn.json?.expiresAt || ''), expBefore, `${label} keepalive changed expiresAt`);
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

    // CSRF required for /ui/api/logs/clear and /ui/api/stop
    assert.equal((await req('POST', '/ui/api/logs/clear', undefined, { Cookie: activeCookie })).status, 403);
    assert.equal((await req('POST', '/ui/api/stop', undefined, { Cookie: activeCookie })).status, 403);

    // Clear logs clears both in-memory activity list and audit.log
    const cleared = await req('POST', '/ui/api/logs/clear', undefined, uiHdrs);
    assert.equal(cleared.status, 200);
    assert.equal(cleared.json?.cleared, true);
    const afterClear = await req('GET', '/ui/api/logs?limit=50', undefined, { Cookie: activeCookie });
    assert.equal(afterClear.status, 200);
    assert.equal(((afterClear.json?.entries as unknown[]) || []).length, 0);
    const auditPath = path.join(home, '.fik', 'audit.log');
    if (fs.existsSync(auditPath)) {
      assert.equal(fs.readFileSync(auditPath, 'utf8'), '');
    }

    // Stop session returns ok/stopping and shuts down server cleanly
    const stopped = await req('POST', '/ui/api/stop', undefined, uiHdrs);
    assert.equal(stopped.status, 200);
    assert.equal(stopped.json?.stopping, true);
    let exited = false;
    for (let i = 0; i < 25; i++) {
      await new Promise((r) => setTimeout(r, 100));
      try {
        await fetch(`http://127.0.0.1:${port}/health`);
      } catch {
        exited = true;
        break;
      }
    }
    assert.equal(exited, true, `${label} server did not stop after POST /ui/api/stop`);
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

test('fik.mjs Web UI enforces API-key isolation, forced 6-char password change, CSRF, live permissions, keepalive, and audit logs', async () => {
  await runWebUiSuite('node', process.execPath, ['fik.mjs'], 19143);
});

test('fik.py Web UI enforces API-key isolation, forced 6-char password change, CSRF, live permissions, keepalive, and audit logs', async () => {
  await runWebUiSuite('py', 'python3', ['fik.py'], 19144);
});

async function runLockoutAndExpirySuite(label: 'node' | 'py', cmd: string, args: string[], portBase: number) {
  const mkServer = async (port: number, extraEnv: Record<string, string> = {}) => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), `fik-sec-${label}-`));
    const home = path.join(base, 'home');
    const root = path.join(base, 'root');
    fs.mkdirSync(home, { recursive: true });
    fs.mkdirSync(root, { recursive: true });
    const key = `fik_${'d'.repeat(36)}`;
    const pw = '135790';
    const child = spawn(cmd, [...args, 'serve', '--port', String(port), '--home', root], {
      env: { ...process.env, HOME: home, FIK_API_KEY: key, FIK_UI_PASSWORD: pw, ...extraEnv },
      stdio: 'ignore',
      detached: false,
    });
    await waitHealth(port);
    return { base, home, root, key, pw, child };
  };
  const cleanup = async (s: { base: string; child: ReturnType<typeof spawn> }) => {
    try { s.child.kill('SIGTERM'); } catch { /* already exited */ }
    await new Promise((r) => setTimeout(r, 150));
    fs.rmSync(s.base, { recursive: true, force: true });
  };
  const req = async (port: number, method: string, p: string, body?: unknown, headers: Record<string, string> = {}) => {
    const res = await fetch(`http://127.0.0.1:${port}${p}`, {
      method,
      headers: { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...headers },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let json: Record<string, unknown> | null = null;
    try { json = JSON.parse(text) as Record<string, unknown>; } catch { json = null; }
    return { status: res.status, text, json, headers: res.headers };
  };

  // 1) IP-independent global lockout on /ui/api/login
  const s1 = await mkServer(portBase);
  try {
    for (let i = 0; i < 4; i++) {
      const r = await req(portBase, 'POST', '/ui/api/login', { password: 'wrong' }, {
        'X-Forwarded-For': `198.51.100.${i + 1}`,
        'CF-Connecting-IP': `203.0.113.${i + 1}`,
      });
      assert.equal(r.status, 401, `${label} login fail ${i + 1}`);
    }
    const fifth = await req(portBase, 'POST', '/ui/api/login', { password: 'wrong' }, {
      'X-Forwarded-For': '198.51.100.99',
      'CF-Connecting-IP': '203.0.113.99',
    });
    assert.equal(fifth.status, 429, `${label} 5th login fail across different IPs must lock`);
    assert.ok(fifth.headers.get('retry-after'));
    const blockedValid = await req(portBase, 'POST', '/ui/api/login', { password: s1.pw }, {
      'X-Forwarded-For': '192.0.2.77',
      'CF-Connecting-IP': '192.0.2.78',
    });
    assert.equal(blockedValid.status, 429, `${label} lockout must persist regardless of IP header`);
  } finally {
    await cleanup(s1);
  }

  // 2) Wrong currentPassword on /ui/api/password counts toward global lockout
  const s2 = await mkServer(portBase + 1);
  try {
    const login = await req(portBase + 1, 'POST', '/ui/api/login', { password: s2.pw });
    assert.equal(login.status, 200);
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const csrf = String(login.json?.csrf || '');
    for (let i = 0; i < 4; i++) {
      const r = await req(portBase + 1, 'POST', '/ui/api/password', { currentPassword: 'wrong', newPassword: 'valid-long-password-1' }, { Cookie: cookie, 'X-FIK-CSRF': csrf });
      assert.equal(r.status, 401, `${label} wrong currentPassword attempt ${i + 1}`);
    }
    const fifth = await req(portBase + 1, 'POST', '/ui/api/password', { currentPassword: 'wrong', newPassword: 'valid-long-password-1' }, { Cookie: cookie, 'X-FIK-CSRF': csrf });
    assert.equal(fifth.status, 429, `${label} 5th wrong currentPassword must trigger global lockout`);
    const loginAfter = await req(portBase + 1, 'POST', '/ui/api/login', { password: s2.pw });
    assert.equal(loginAfter.status, 429, `${label} login must share global lockout counter`);
  } finally {
    await cleanup(s2);
  }

  // 3) Startup code expires after TTL
  const s3 = await mkServer(portBase + 2, { FIK_STARTUP_CODE_TTL_SEC: '1' });
  try {
    await new Promise((r) => setTimeout(r, 1250));
    const expired = await req(portBase + 2, 'POST', '/ui/api/login', { password: s3.pw });
    assert.equal(expired.status, 401, `${label} expired startup code must be rejected`);
    assert.match(expired.text, /expired/i);
  } finally {
    await cleanup(s3);
  }

  // 4) Max session lifetime expires even when keepalive ping is active
  const s4 = await mkServer(portBase + 3, { FIK_MAX_LIFETIME_SEC: '2' });
  try {
    const login = await req(portBase + 3, 'POST', '/ui/api/login', { password: s4.pw });
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const csrf = String(login.json?.csrf || '');
    await req(portBase + 3, 'POST', '/ui/api/password', { currentPassword: s4.pw, newPassword: 'valid-long-password-2' }, { Cookie: cookie, 'X-FIK-CSRF': csrf });
    await req(portBase + 3, 'POST', '/ui/api/keepalive', { mode: 'ping' }, { Cookie: cookie, 'X-FIK-CSRF': csrf });
    await new Promise((r) => setTimeout(r, 2400));
    let expiredOk = false;
    try {
      const after = await fetch(`http://127.0.0.1:${portBase + 3}/health`);
      expiredOk = after.status === 410;
    } catch {
      expiredOk = true; // Server closed and exited on deadline
    }
    assert.equal(expiredOk, true, `${label} server must return 410 or exit after max lifetime`);
  } finally {
    await cleanup(s4);
  }
}

test('fik.mjs enforces IP-independent lockout, currentPassword lockout, startup expiry, and max lifetime', async () => {
  await runLockoutAndExpirySuite('node', process.execPath, ['fik.mjs'], 19150);
});

test('fik.py enforces IP-independent lockout, currentPassword lockout, startup expiry, and max lifetime', async () => {
  await runLockoutAndExpirySuite('py', 'python3', ['fik.py'], 19155);
});

async function runRootDefaultsAndDropSuite(label: 'node' | 'py', cmd: string, args: string[], portBase: number) {
  if (typeof process.geteuid !== 'function' || process.geteuid() !== 0) {
    return;
  }
  const base = fs.mkdtempSync(path.join(os.tmpdir(), `fik-root-${label}-`));
  const home = path.join(base, 'home');
  const root = path.join(base, 'root');
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  fs.mkdirSync(root, { recursive: true, mode: 0o755 });
  fs.chmodSync(base, 0o755);
  fs.chmodSync(root, 0o755);
  fs.writeFileSync(path.join(root, 'root_only.txt'), 'ROOT_SECRET', { mode: 0o600 });
  fs.chmodSync(path.join(root, 'root_only.txt'), 0o600);
  fs.writeFileSync(path.join(root, 'public.txt'), 'WORLD_OK', { mode: 0o644 });
  fs.chmodSync(path.join(root, 'public.txt'), 0o644);

  const key = `fik_${'e'.repeat(36)}`;
  const env = { ...process.env, HOME: home, FIK_API_KEY: key, FIK_UI_PASSWORD: '246810' };
  const apiReq = async (port: number, method: string, p: string, body?: unknown) => {
    const res = await fetch(`http://127.0.0.1:${port}${p}`, {
      method,
      headers: { Authorization: `Bearer ${key}`, ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let json: Record<string, unknown> | null = null;
    try { json = JSON.parse(text) as Record<string, unknown>; } catch { json = null; }
    return { status: res.status, text, json };
  };

  // 1) Default startup as root => readOnly=true, noSudo=true, noRoot=true
  const cDef = spawn(cmd, [...args, 'serve', '--port', String(portBase), '--home', root], { env, stdio: 'ignore', detached: false });
  try {
    await waitHealth(portBase);
    const info = await apiReq(portBase, 'GET', '/api/v1/host/info');
    assert.equal(info.status, 200);
    assert.equal(info.json?.mode, 'read-only', `${label} default as root must be read-only`);
    assert.equal((await apiReq(portBase, 'POST', '/api/v1/fs/write', { path: 'x.txt', content: 'no' })).status, 400);
    assert.equal((await apiReq(portBase, 'POST', '/api/v1/shell/exec', { command: 'id' })).status, 400);
  } finally {
    try { cDef.kill('SIGTERM'); } catch { /* already exited */ }
    await new Promise((r) => setTimeout(r, 150));
  }

  // 2) With --allow-write --allow-sudo (keeping default noRoot=true), OS privileges drop to nobody (65534)
  const cDrop = spawn(cmd, [...args, 'serve', '--port', String(portBase + 1), '--home', root, '--allow-write', '--allow-sudo'], { env, stdio: 'ignore', detached: false });
  try {
    await waitHealth(portBase + 1);
    const idRes = await apiReq(portBase + 1, 'POST', '/api/v1/shell/exec', { command: 'id -u' });
    assert.equal(idRes.status, 200);
    assert.equal(String(idRes.json?.stdout || '').trim(), '65534', `${label} shell_exec must run as nobody (65534)`);

    const envRes = await apiReq(portBase + 1, 'POST', '/api/v1/shell/exec', { command: 'env' });
    assert.equal(envRes.status, 200);
    assert.equal(String(envRes.json?.stdout || '').includes('FIK_API_KEY'), false, `${label} child env leaked FIK_API_KEY`);
    assert.equal(String(envRes.json?.stdout || '').includes('FIK_UI_PASSWORD'), false, `${label} child env leaked FIK_UI_PASSWORD`);

    const shadow = await apiReq(portBase + 1, 'POST', '/api/v1/shell/exec', { command: 'cat /etc/shadow' });
    assert.ok(shadow.status === 400 || shadow.json?.ok === false, `${label} nobody must not read /etc/shadow`);

    assert.equal((await apiReq(portBase + 1, 'GET', '/api/v1/fs/read?path=root_only.txt')).status, 400, `${label} fs_read must fail on 0600 root file`);
    const pub = await apiReq(portBase + 1, 'GET', '/api/v1/fs/read?path=public.txt');
    assert.equal(pub.status, 200, `${label} fs_read must succeed on 0644 file`);
    assert.equal(pub.json?.content, 'WORLD_OK');
    const infoDrop = await apiReq(portBase + 1, 'GET', '/api/v1/host/info');
    assert.equal(infoDrop.status, 200);
    assert.equal(infoDrop.json?.hostRootWritable, false, `${label} host_info must report hostRootWritable=false for 0755 root-owned dir`);
    assert.equal(infoDrop.json?.effectiveUser, 'nobody', `${label} host_info must report effectiveUser=nobody`);
    assert.equal((await apiReq(portBase + 1, 'POST', '/api/v1/fs/write', { path: 'nope.txt', content: 'x' })).status, 400, `${label} fs_write into root-owned 0755 dir must fail`);
    assert.equal((await apiReq(portBase + 1, 'DELETE', '/api/v1/fs/delete', { path: 'public.txt' })).status, 400, `${label} fs_delete in root-owned 0755 dir must fail`);
    const logBlocked = await apiReq(portBase + 1, 'GET', '/api/v1/logs/tail?path=fik');
    assert.equal(logBlocked.status, 400, `${label} log_tail shortcut fik must be blocked under root+noRoot`);
    assert.match(logBlocked.text, /fik logs/, `${label} log_tail shortcut error must mention fik logs`);
    assert.match(logBlocked.text, /--allow-root/, `${label} log_tail shortcut error must mention --allow-root`);
    const procDrop = await apiReq(portBase + 1, 'GET', '/api/v1/proc/list');
    assert.equal(procDrop.status, 200, `${label} proc_list failed under root+noRoot`);
    assert.match(String(procDrop.json?.note || ''), /nobody/, `${label} proc_list must note filtering to nobody`);
  } finally {
    try { cDrop.kill('SIGTERM'); } catch { /* already exited */ }
    await new Promise((r) => setTimeout(r, 150));
  }

  // 3) With HOME=/root, --allow-write, no --home, default root becomes a writable 0700 workspace owned by nobody
  const wsEnv = { ...process.env, HOME: '/root', FIK_API_KEY: key, FIK_UI_PASSWORD: '246810' };
  const wsArgs = args.map((a) => path.resolve(a));
  const cWs = spawn(cmd, [...wsArgs, 'serve', '--port', String(portBase + 2), '--allow-write', '--allow-sudo'], { env: wsEnv, cwd: root, stdio: 'ignore', detached: false });
  try {
    await waitHealth(portBase + 2);
    const infoWs = await apiReq(portBase + 2, 'GET', '/api/v1/host/info');
    assert.equal(infoWs.status, 200);
    assert.equal(infoWs.json?.hostRootWritable, true, `${label} auto workspace must be writable by nobody`);
    assert.equal(infoWs.json?.effectiveUser, 'nobody');
    const wsPath = String(infoWs.json?.home || '');
    assert.ok(wsPath.startsWith('/tmp/fik-workspace'), `${label} expected /tmp/fik-workspace*, got ${wsPath}`);
    assert.equal((await apiReq(portBase + 2, 'POST', '/api/v1/fs/write', { path: 'crud.txt', content: 'WORKS' })).status, 200, `${label} fs_write must succeed in auto workspace`);
    const readWs = await apiReq(portBase + 2, 'GET', '/api/v1/fs/read?path=crud.txt');
    assert.equal(readWs.status, 200);
    assert.equal(readWs.json?.content, 'WORKS');
    assert.equal((await apiReq(portBase + 2, 'DELETE', '/api/v1/fs/delete', { path: 'crud.txt' })).status, 200);
    assert.equal((await apiReq(portBase + 2, 'GET', '/api/v1/fs/list?path=%2Ftmp')).status, 400, `${label} escaping auto workspace to /tmp must still be blocked`);
  } finally {
    try { cWs.kill('SIGTERM'); } catch { /* already exited */ }
    await new Promise((r) => setTimeout(r, 150));
    fs.rmSync(base, { recursive: true, force: true });
  }
}

test('fik.mjs defaults safe as root and drops OS privileges to nobody for commands and files', async () => {
  await runRootDefaultsAndDropSuite('node', process.execPath, ['fik.mjs'], 19160);
});

test('fik.py defaults safe as root and drops OS privileges to nobody for commands and files', async () => {
  await runRootDefaultsAndDropSuite('py', 'python3', ['fik.py'], 19163);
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

test('fik.mjs and fik.py retry cloudflared with --protocol http2 on default failure', () => {
  for (const [label, cmd, args] of [
    ['node', process.execPath, ['fik.mjs']],
    ['py', 'python3', ['fik.py']],
  ] as const) {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), `fik-cf-${label}-`));
    const tmpHome = path.join(tmpBase, 'home');
    const tmpBin = path.join(tmpBase, 'bin');
    const callsLog = path.join(tmpBase, 'calls.log');
    fs.mkdirSync(tmpHome, { recursive: true });
    fs.mkdirSync(tmpBin, { recursive: true });

    const fakeCf = path.join(tmpBin, 'cloudflared');
    fs.writeFileSync(
      fakeCf,
      [
        '#!/bin/sh',
        'if [ "$1" = "--version" ]; then echo "cloudflared version fake"; exit 0; fi',
        `echo "$@" >> "${callsLog}"`,
        'case " $* " in',
        '  *" --protocol http2 "*)',
        '    echo "INF https://fallback-ok-123.trycloudflare.com"',
        '    echo "INF Registered tunnel connection connIndex=0"',
        '    sleep 30',
        '    ;;',
        '  *)',
        '    echo "INF precheck complete suggested_protocol=quic"',
        '    exit 1',
        '    ;;',
        'esac',
        '',
      ].join('\n'),
      { mode: 0o755 }
    );

    const env = { ...process.env, HOME: tmpHome, PATH: `${tmpBin}:${process.env.PATH || ''}` };
    try {
      const out = execFileSync(cmd, [...args, 'start'], { env, encoding: 'utf8', timeout: 20000 });
      assert.match(out, /retrying with --protocol http2/i, `${label} did not log http2 fallback`);
      assert.ok(out.includes('https://fallback-ok-123.trycloudflare.com'), `${label} missing fallback tunnel URL`);
      const calls = fs.readFileSync(callsLog, 'utf8').trim().split('\n');
      assert.equal(calls.length, 2, `${label} expected 2 cloudflared calls, got ${calls.length}`);
      assert.ok(!calls[0].includes('--protocol http2'), `${label} first call should use default protocol`);
      assert.ok(calls[1].includes('--protocol http2'), `${label} second call must pass --protocol http2`);
    } finally {
      try {
        execFileSync(cmd, [...args, 'stop'], { env, stdio: 'ignore' });
      } catch {
        // Ignore cleanup errors
      }
      fs.rmSync(tmpBase, { recursive: true, force: true });
    }
  }
});

async function runPolicyAuditAndAdminSetupSuite(label: 'node' | 'py', cmd: string, args: string[], port: number) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), `fik-setup-${label}-`));
  const home = path.join(base, 'home');
  const root = path.join(base, 'workspace');
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(root, { recursive: true });

  const key = `fik_${'f'.repeat(36)}`;
  const initialPw = '908172';
  const env = { ...process.env, HOME: home, FIK_API_KEY: key, FIK_UI_PASSWORD: initialPw };
  const child = spawn(cmd, [...args, 'serve', '--port', String(port), '--home', root, '--allow-write'], {
    env,
    stdio: 'ignore',
    detached: false,
  });

  try {
    await waitHealth(port);
    const req = async (method: string, p: string, body?: unknown, headers: Record<string, string> = {}) => {
      const res = await fetch(`http://127.0.0.1:${port}${p}`, {
        method,
        headers: { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...headers },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const text = await res.text();
      let json: Record<string, unknown> | null = null;
      try { json = JSON.parse(text) as Record<string, unknown>; } catch { json = null; }
      return { status: res.status, text, json, headers: res.headers };
    };

    const apiHdrs = { Authorization: `Bearer ${key}` };

    // 1) Escape error names configured host root and --home hint
    const escapeRes = await req('GET', '/api/v1/fs/list?path=%2Ftmp', undefined, apiHdrs);
    assert.equal(escapeRes.status, 400, `${label} fs/list /tmp must be blocked`);
    assert.ok(escapeRes.text.includes(fs.realpathSync(root)), `${label} escape error must name configured host root`);
    assert.match(escapeRes.text, /--home/, `${label} escape error must mention --home`);

    // 2) no-root allows harmless read-only sysinfo and systemctl --version
    for (const okCmd of [
      'cat /proc/meminfo | head -5',
      'head -5 /etc/os-release',
      'ls /run/systemd/system 2>&1; which systemctl; systemctl --version 2>&1 | head -1',
    ]) {
      const res = await req('POST', '/api/v1/shell/exec', { command: okCmd }, apiHdrs);
      assert.equal(res.status, 200, `${label} allowed sysinfo command blocked: ${okCmd} -> ${res.text}`);
    }

    // 3) no-root and no-sudo still block sensitive paths/writes/commands and name the matched token
    const blockedCases: Array<[string, RegExp]> = [
      ['cat /etc/passwd', /matched path:\s*\/etc/i],
      ['cat /proc/net/tcp', /matched path:\s*\/proc/i],
      ['echo x > /etc/os-release', /no-root policy/i],
      ['echo x>/etc/os-release', /no-root policy/i],
      ['rm /etc/os-release', /no-root policy/i],
      ['chown nobody file', /matched command:\s*chown/i],
      ['sudo id', /matched command:\s*sudo/i],
      ['ls -la /root', /matched path:\s*\/root outside host root/i],
    ];
    for (const [badCmd, pattern] of blockedCases) {
      const res = await req('POST', '/api/v1/shell/exec', { command: badCmd }, apiHdrs);
      assert.equal(res.status, 400, `${label} expected 400 for ${badCmd}, got ${res.status}`);
      assert.match(res.text, pattern, `${label} unexpected block reason for "${badCmd}": ${res.text}`);
    }

    // 4) First-login create-admin-account flow: omit currentPassword, set adminName
    const login = await req('POST', '/ui/api/login', { password: initialPw });
    assert.equal(login.status, 200);
    assert.equal(login.json?.mustChangePassword, true);
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    let csrf = String(login.json?.csrf || '');

    const setup = await req('POST', '/ui/api/password', { adminName: 'Andi', newPassword: '654321' }, { Cookie: cookie, 'X-FIK-CSRF': csrf });
    assert.equal(setup.status, 200, `${label} first-login setup without currentPassword failed: ${setup.text}`);
    assert.equal(setup.json?.mustChangePassword, false);
    assert.equal(setup.json?.adminName, 'Andi');
    csrf = String(setup.json?.csrf || '');

    const state = await req('GET', '/ui/api/state', undefined, { Cookie: cookie });
    assert.equal(state.status, 200);
    assert.equal(state.json?.adminName, 'Andi');
    assert.ok(String(state.json?.effectiveUser || '').length > 0, `${label} missing effectiveUser in /ui/api/state`);

    // Subsequent password change MUST still require currentPassword
    const noCurrentAfter = await req('POST', '/ui/api/password', { newPassword: '999999' }, { Cookie: cookie, 'X-FIK-CSRF': csrf });
    assert.equal(noCurrentAfter.status, 401, `${label} omitting currentPassword after setup must be rejected`);

    // 5) Audit logs record mode, readOnly, noRoot, hostRoot, and effectiveUser
    const logs = await req('GET', '/ui/api/logs?limit=50', undefined, { Cookie: cookie });
    assert.equal(logs.status, 200);
    const entries = (logs.json?.entries as Array<Record<string, unknown>>) || [];
    assert.ok(entries.length >= blockedCases.length);
    const sample = entries.find((e) => e.blocked === true);
    assert.ok(sample, `${label} expected a blocked entry in activity log`);
    assert.equal(sample.readOnly, false);
    assert.equal(sample.noRoot, true);
    assert.equal(sample.hostRoot, root);
    assert.ok(String(sample.mode || '').length > 0);
    assert.ok(String(sample.effectiveUser || '').length > 0);

    const auditRaw = fs.readFileSync(path.join(home, '.fik', 'audit.log'), 'utf8');
    assert.match(auditRaw, /mode=\S+\s+root=\S+\s+user=\S+/, `${label} audit.log missing mode/root/user metadata`);
  } finally {
    try { child.kill('SIGTERM'); } catch { /* already exited */ }
    await new Promise((r) => setTimeout(r, 150));
    fs.rmSync(base, { recursive: true, force: true });
  }
}

test('fik.mjs explains root escapes and no-root blocks, allows read-only sysinfo, logs mode metadata, and supports create-admin setup', async () => {
  await runPolicyAuditAndAdminSetupSuite('node', process.execPath, ['fik.mjs'], 19168);
});

test('fik.py explains root escapes and no-root blocks, allows read-only sysinfo, logs mode metadata, and supports create-admin setup', async () => {
  await runPolicyAuditAndAdminSetupSuite('py', 'python3', ['fik.py'], 19169);
});

