import test from 'node:test';
import assert from 'node:assert/strict';
import {
  FIK_TOOLS,
  buildAgentPrompt,
  buildMcpJson,
  buildStartCommand,
  filterTools,
  generatePreviewBundle,
  sanitizeOrigin,
  validateTryCloudflareUrl,
} from './fik-spec';
import { buildFikCliScript, buildInstallScript, buildStartShimScript } from './cli-script';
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
});

test('filterTools matches category and search query', () => {
  assert.equal(filterTools(FIK_TOOLS, 'all', '').length, FIK_TOOLS.length);
  assert.equal(filterTools(FIK_TOOLS, 'files', '').length, 4);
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
});

test('generated CLI and installer contain required commands and safeguards', () => {
  const cli = buildFikCliScript();
  assert.ok(cli.includes('timingSafeEqual'));
  assert.ok(cli.includes('resolveConfinedPath'));
  assert.ok(cli.includes('trycloudflare\\.com'));
  assert.ok(cli.includes('cpanel_uapi'));
  assert.ok(cli.includes('start fik'));
  assert.ok(cli.includes('stopExistingSession'));

  const shim = buildStartShimScript();
  assert.ok(shim.includes('if [ "$1" = "fik" ]'));

  const install = buildInstallScript('https://demo.example.com');
  assert.ok(install.includes('https://demo.example.com/api/cli'));
  assert.ok(install.includes('start fik'));
});

test('dry-run MCP handler enforces read-only and no-shell modes', () => {
  const initRes = handleDryRunRpc(buildRpcPreset('initialize'), {
    readOnly: false,
    noShell: false,
    port: '',
    home: '',
  });
  assert.ok(initRes.result && !initRes.error);

  const readOnlyList = handleDryRunRpc(buildRpcPreset('tools/list'), {
    readOnly: true,
    noShell: false,
    port: '',
    home: '',
  });
  const readOnlyNames = ((readOnlyList.result as { tools: Array<{ name: string }> }).tools).map((t) => t.name);
  assert.deepEqual(readOnlyNames, ['host_info', 'fs_list', 'fs_read']);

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
