import test from 'node:test';
import assert from 'node:assert/strict';
import {
  FIK_TOOLS,
  buildAgentPrompt,
  buildMcpJson,
  buildStartCommand,
  filterTools,
  formatTerminalOutput,
  generatePreviewBundle,
  sanitizeOrigin,
  validateTryCloudflareUrl,
} from './fik-spec';
import fs from 'node:fs';
import {
  buildFikCliScript,
  buildInstallScript,
  buildStartShimScript,
  buildUninstallScript,
  buildUninstallShimScript,
} from './cli-script';
import { FIK_RAW_BASE, FIK_REPO_URL } from './fik-spec';
import { buildRpcPreset, handleDryRunRpc } from './mcp-protocol';

test('buildStartCommand reflects flags cleanly', () => {
  assert.equal(buildStartCommand({ readOnly: false, noShell: false, port: '', home: '' }), 'start fik');
  assert.equal(
    buildStartCommand({ readOnly: true, noShell: true, port: '4318', home: '/home/demo' }),
    'start fik --read-only --port 4318 --home /home/demo'
  );
  assert.equal(
    buildStartCommand({ readOnly: false, noShell: true, port: 'abc', home: '' }),
    'start fik --no-shell'
  );
  assert.equal(
    buildStartCommand({ readOnly: false, noShell: false, keepalive: true, background: false, port: '', home: '' }),
    'start fik --keepalive'
  );
  assert.equal(
    buildStartCommand({ readOnly: false, noShell: false, keepalive: true, background: true, port: '', home: '' }),
    'start fik --background'
  );
  assert.equal(
    buildStartCommand({
      readOnly: false,
      allowWrite: true,
      noShell: false,
      allowSudo: true,
      allowRoot: true,
      maxLifetime: '60',
      port: '',
      home: '',
    }),
    'start fik --allow-write --allow-sudo --allow-root --max-lifetime 60'
  );
  assert.equal(
    buildStartCommand({
      readOnly: true,
      allowWrite: true,
      noShell: false,
      maxLifetime: '240',
      port: '',
      home: '',
    }),
    'start fik --read-only'
  );
});

test('formatTerminalOutput displays v1.5.0 safe defaults, Web UI hint, Password, and Expires', () => {
  const bundle = generatePreviewBundle({ readOnly: false, noShell: false, port: '', home: '' });
  const out = formatTerminalOutput(bundle);
  assert.ok(out.includes('Web UI:'));
  assert.ok(out.includes('1.1.1.1 DNS'));
  assert.ok(out.includes('Password:'));
  assert.ok(out.includes('Expires:'));
  assert.ok(out.includes('no-sudo, no-root'));
});

test('generatePreviewBundle produces unique keys and valid MCP config', () => {
  const flags = { readOnly: false, noShell: false, port: '', home: '' };
  const a = generatePreviewBundle(flags);
  const b = generatePreviewBundle(flags);
  assert.match(a.apiKey, /^fik_[0-9a-f]{36}$/);
  assert.notEqual(a.apiKey, b.apiKey);
  assert.match(a.mcpUrl, /^https:\/\/[a-z0-9-]+\.trycloudflare\.com\/mcp$/);
  const json = buildMcpJson(a);
  assert.equal(json.mcpServers['fik-host'].url, a.mcpUrl);
  assert.equal(json.mcpServers['fik-host'].headers.Authorization, `Bearer ${a.apiKey}`);
  assert.ok(buildAgentPrompt(a).includes(a.apiKey));
  assert.ok(buildAgentPrompt(a, 'claude').includes('claude mcp add'));
  assert.ok(buildAgentPrompt(a, 'openbot').includes('OpenBot'));
  const cursorJson = buildMcpJson(a, 'cursor');
  assert.equal('type' in cursorJson.mcpServers['fik-host'], false);
});

test('filterTools matches category and search query', () => {
  assert.equal(FIK_TOOLS.length, 12);
  assert.equal(filterTools(FIK_TOOLS, 'all', '').length, FIK_TOOLS.length);
  assert.equal(filterTools(FIK_TOOLS, 'files', '').length, 6);
  assert.equal(filterTools(FIK_TOOLS, 'host', '').length, 4);
  const cpanel = filterTools(FIK_TOOLS, 'all', 'cpanel');
  assert.equal(cpanel.length, 1);
  assert.equal(cpanel[0].name, 'cpanel_uapi');
});

test('sanitizeOrigin blocks unsafe schemes and strips paths/injection', () => {
  assert.equal(sanitizeOrigin('https://host.example.com:8443'), 'https://host.example.com:8443');
  assert.equal(sanitizeOrigin('javascript:alert(1)'), 'https://example.com');
  assert.equal(sanitizeOrigin('https://bad.host/;rm -rf /'), 'https://bad.host');
  assert.equal(sanitizeOrigin('https://not valid host/'), 'https://example.com');
});

test('validateTryCloudflareUrl enforces SSRF allowlist', () => {
  assert.equal(validateTryCloudflareUrl('https://my-tunnel-123.trycloudflare.com/mcp').ok, true);
  assert.equal(validateTryCloudflareUrl('http://my-tunnel-123.trycloudflare.com/mcp').ok, false);
  assert.equal(validateTryCloudflareUrl('http://127.0.0.1:4318/mcp').ok, false);
  assert.equal(validateTryCloudflareUrl('https://169.254.169.254/latest/meta-data').ok, false);
  assert.equal(validateTryCloudflareUrl('https://evil.example.com/mcp').ok, false);
  assert.equal(validateTryCloudflareUrl('https://foo.trycloudflare.com:8443/mcp').ok, false);
  assert.equal(validateTryCloudflareUrl('https://user:pass@foo.trycloudflare.com/mcp').ok, false);
  assert.equal(validateTryCloudflareUrl('https://[::1]/mcp').ok, false);
  assert.equal(validateTryCloudflareUrl('https://foo.trycloudflare.com./mcp').ok, false);
  assert.equal(validateTryCloudflareUrl('https://-bad.trycloudflare.com/mcp').ok, false);
});

test('generated CLI, installer, and uninstaller match repo files and safeguards', () => {
  const cli = buildFikCliScript();
  assert.ok(cli.includes('timingSafeEqual'));
  assert.ok(cli.includes('resolveConfinedPath'));
  assert.ok(cli.includes('trycloudflare\\.com'));
  assert.ok(cli.includes('cpanel_uapi'));
  assert.ok(cli.includes('start fik'));
  assert.ok(cli.includes('uninstall fik'));
  assert.ok(cli.includes('stopExistingSession'));
  assert.ok(cli.includes(FIK_REPO_URL));

  const startShim = buildStartShimScript();
  assert.ok(startShim.includes('# fik-start-shim'));
  assert.ok(startShim.includes('= "fik"'));

  const uninstallShim = buildUninstallShimScript();
  assert.ok(uninstallShim.includes('# fik-uninstall-shim'));
  assert.ok(uninstallShim.includes('uninstall'));

  const install = buildInstallScript(FIK_RAW_BASE);
  assert.ok(install.includes(FIK_RAW_BASE));
  assert.ok(install.includes('FIK_RUNTIME'));
  assert.ok(install.includes('releases/latest/download'));
  assert.ok(install.includes('fik.mjs'));
  assert.ok(install.includes('fik.py'));
  assert.ok(install.includes('fik.rb'));
  assert.ok(install.includes('download_file'));
  assert.ok(install.includes('uninstall fik'));

  const uninstall = buildUninstallScript();
  assert.ok(uninstall.includes('# fik-start-shim'));
  assert.ok(uninstall.includes('# fik-uninstall-shim'));
  assert.ok(uninstall.includes('python3'));

  assert.equal(fs.readFileSync('fik.mjs', 'utf8'), cli);
  assert.equal(fs.readFileSync('install.sh', 'utf8'), install);
  assert.equal(fs.readFileSync('uninstall.sh', 'utf8'), uninstall);
  assert.equal(fs.readFileSync('start', 'utf8'), startShim);
  assert.equal(fs.readFileSync('uninstall', 'utf8'), uninstallShim);

  const pyCli = fs.readFileSync('fik.py', 'utf8');
  assert.ok(pyCli.startsWith('#!/usr/bin/env python3'));
  assert.ok(pyCli.includes('hmac.compare_digest'));
  assert.ok(pyCli.includes('resolve_confined_path'));
  assert.ok(pyCli.includes('cpanel_uapi'));
  assert.ok(pyCli.includes('uninstall'));

  const rbCli = fs.readFileSync('fik.rb', 'utf8');
  assert.ok(rbCli.startsWith('#!/usr/bin/env ruby'));
  assert.ok(rbCli.includes('fixed_length_secure_compare'));
  assert.ok(rbCli.includes('cpanel_uapi'));
  assert.ok(rbCli.includes('uninstall'));

  const goCli = fs.readFileSync('cmd/fik/main.go', 'utf8');
  assert.ok(goCli.includes('subtle.ConstantTimeCompare'));
  assert.ok(goCli.includes('cpanel_uapi'));
  assert.ok(goCli.includes('uninstall'));
  assert.ok(fs.readFileSync('go.mod', 'utf8').includes('module github.com/Andijabir/Fik'));
  assert.ok(fs.readFileSync('.github/workflows/release.yml', 'utf8').includes("CGO_ENABLED: '0'"));

  for (const [label, src] of [
    ['fik.mjs', cli],
    ['fik.py', pyCli],
    ['fik.rb', rbCli],
    ['cmd/fik/main.go', goCli],
  ] as const) {
    for (const token of ['fs_search', 'fs_patch', 'log_tail', 'proc_list', 'cron_list', 'doctor', '--background', '--protocol', 'http2', 'FIK_API_KEY', 'keyHash', 'Local /mcp auth', 'Public /mcp auth', 'audit.log', 'fik logs', 'fik update', 'server/discover', '2026-07-28', 'MCP-Protocol-Version', '1.5.0', '/ui/api/login', '/ui/api/logs/clear', '/ui/api/stop', 'X-FIK-CSRF', 'fik-keepalive', '--no-sudo', '--no-root', '--allow-write', '--allow-sudo', '--allow-root', '--max-lifetime', 'max-session-lifetime-expired', 'Agent API key cannot access Web UI', 'nobody']) {
      assert.ok(src.includes(token), `${label} missing ${token}`);
    }
    assert.ok(src.includes('noSudo') || src.includes('no_sudo') || src.includes('NoSudo'), `${label} missing noSudo policy`);
    assert.ok(src.includes('noRoot') || src.includes('no_root') || src.includes('NoRoot'), `${label} missing noRoot policy`);
    assert.ok(src.includes('mustChangePassword') || src.includes('must_change_password') || src.includes('MustChangePassword'), `${label} missing mustChangePassword gate`);
    assert.ok(!src.includes('__FIK_UI_HTML__'), `${label} still has __FIK_UI_HTML__ placeholder`);
  }

  assert.ok(cli.includes('mkdtempSync') && cli.includes("'-tvzf'"));
  assert.ok(pyCli.includes('member.isfile()') && !pyCli.includes('extractall'));
  assert.ok(rbCli.includes('Dir.mktmpdir') && rbCli.includes("'-tvzf'"));
  assert.ok(goCli.includes('tar.TypeReg') && goCli.includes('io.LimitReader'));
  assert.ok(install.includes('curl -4 -fsSL --show-error') && install.includes('/usr/local/bin'));
  assert.ok(uninstall.includes('/usr/local/bin'));
  assert.ok(cli.includes('/usr/local/bin') && pyCli.includes('/usr/local/bin') && rbCli.includes('/usr/local/bin') && goCli.includes('/usr/local/bin'));
  assert.ok(pyCli.includes('line_buffering=True') && pyCli.includes('PYTHONUNBUFFERED'));
});

test('dry-run MCP handler enforces read-only and no-shell modes', () => {
  const initRes = handleDryRunRpc(buildRpcPreset('initialize'), {
    readOnly: false,
    noShell: false,
    port: '',
    home: '',
  });
  assert.ok(initRes.result && !initRes.error);
  assert.equal((initRes.result as { protocolVersion?: string }).protocolVersion, '2026-07-28');

  const discoverRes = handleDryRunRpc(
    { jsonrpc: '2.0', id: 10, method: 'server/discover', params: {} },
    { readOnly: false, noShell: false, port: '', home: '' }
  );
  assert.equal((discoverRes.result as { resultType?: string }).resultType, 'complete');
  assert.ok((discoverRes.result as { supportedVersions?: string[] }).supportedVersions?.includes('2026-07-28'));

  const readOnlyList = handleDryRunRpc(buildRpcPreset('tools/list'), {
    readOnly: true,
    noShell: false,
    port: '',
    home: '',
  });
  const readOnlyNames = ((readOnlyList.result as { tools: Array<{ name: string }> }).tools).map((t) => t.name);
  assert.deepEqual(readOnlyNames, ['host_info', 'log_tail', 'proc_list', 'cron_list', 'fs_list', 'fs_search', 'fs_read']);

  const blockedShell = handleDryRunRpc(
    {
      jsonrpc: '2.0',
      id: 9,
      method: 'tools/call',
      params: { name: 'shell_exec', arguments: { command: 'whoami' } },
    },
    { readOnly: false, noShell: true, port: '', home: '' }
  );
  assert.equal((blockedShell.result as { isError?: boolean }).isError, true);
});
