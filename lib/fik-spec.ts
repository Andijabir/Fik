export type ToolCategory = 'host' | 'files' | 'cpanel' | 'shell';

export interface ToolParam {
  name: string;
  type: 'string' | 'number' | 'boolean' | 'object';
  required: boolean;
  description: string;
}

export interface FikToolSpec {
  name: string;
  category: ToolCategory;
  description: string;
  restMethod: 'GET' | 'POST' | 'DELETE';
  restPath: string;
  readOnly: boolean;
  requiresShell?: boolean;
  params: ToolParam[];
  exampleArgs: Record<string, unknown>;
}

export const FIK_VERSION = '1.5.0';
export const FIK_REPO_URL = 'https://github.com/Andijabir/Fik';
export const FIK_RAW_BASE = 'https://raw.githubusercontent.com/Andijabir/Fik/main';

export type FikRuntime = 'auto' | 'node' | 'python' | 'ruby' | 'go';
export type AgentPreset = 'generic' | 'claude' | 'cursor' | 'openbot';

export const FIK_TOOLS: FikToolSpec[] = [
  {
    name: 'host_info',
    category: 'host',
    description: 'Return OS, hostname, runtime version, home directory, disk usage, and active permission mode.',
    restMethod: 'GET',
    restPath: '/api/v1/host/info',
    readOnly: true,
    params: [],
    exampleArgs: {},
  },
  {
    name: 'log_tail',
    category: 'host',
    description: 'Read the last N lines (default 50, max 500) of a confined file or shortcut (fik, tunnel, server).',
    restMethod: 'GET',
    restPath: '/api/v1/logs/tail',
    readOnly: true,
    params: [
      { name: 'path', type: 'string', required: false, description: 'Shortcut ("fik", "tunnel", "server") or relative file path' },
      { name: 'lines', type: 'number', required: false, description: 'Number of trailing lines (default 50, max 500)' },
    ],
    exampleArgs: { path: 'tunnel', lines: 50 },
  },
  {
    name: 'proc_list',
    category: 'host',
    description: 'List running processes owned by the current host user (ps -u).',
    restMethod: 'GET',
    restPath: '/api/v1/proc/list',
    readOnly: true,
    params: [],
    exampleArgs: {},
  },
  {
    name: 'cron_list',
    category: 'host',
    description: 'List crontab entries for the current host user (crontab -l).',
    restMethod: 'GET',
    restPath: '/api/v1/cron/list',
    readOnly: true,
    params: [],
    exampleArgs: {},
  },
  {
    name: 'fs_list',
    category: 'files',
    description: 'List files and directories inside the confined host root (for example public_html).',
    restMethod: 'GET',
    restPath: '/api/v1/fs/list',
    readOnly: true,
    params: [
      { name: 'path', type: 'string', required: false, description: 'Relative path from host root. Defaults to "."' },
    ],
    exampleArgs: { path: 'public_html' },
  },
  {
    name: 'fs_search',
    category: 'files',
    description: 'Search filenames and optional text content inside the confined host root (skips node_modules and .git).',
    restMethod: 'GET',
    restPath: '/api/v1/fs/search',
    readOnly: true,
    params: [
      { name: 'query', type: 'string', required: true, description: 'Substring to match against file names or contents' },
      { name: 'path', type: 'string', required: false, description: 'Relative directory to search. Defaults to "."' },
      { name: 'content', type: 'boolean', required: false, description: 'Also search inside text files (default false)' },
      { name: 'maxResults', type: 'number', required: false, description: 'Max matches to return (default 50, max 200)' },
    ],
    exampleArgs: { query: 'index', path: 'public_html', content: true },
  },
  {
    name: 'fs_read',
    category: 'files',
    description: 'Read a UTF-8 file inside the confined host root (capped at 512 KB).',
    restMethod: 'GET',
    restPath: '/api/v1/fs/read',
    readOnly: true,
    params: [
      { name: 'path', type: 'string', required: true, description: 'Relative file path from host root' },
    ],
    exampleArgs: { path: 'public_html/index.html' },
  },
  {
    name: 'fs_write',
    category: 'files',
    description: 'Create or overwrite a UTF-8 file inside the confined host root, creating missing parent folders.',
    restMethod: 'POST',
    restPath: '/api/v1/fs/write',
    readOnly: false,
    params: [
      { name: 'path', type: 'string', required: true, description: 'Relative file path from host root' },
      { name: 'content', type: 'string', required: true, description: 'UTF-8 file content to write' },
    ],
    exampleArgs: { path: 'public_html/hello.txt', content: 'Deployed via fik MCP' },
  },
  {
    name: 'fs_patch',
    category: 'files',
    description: 'Apply an exact find-and-replace edit in a confined UTF-8 file. Fails if target text is missing or non-unique.',
    restMethod: 'POST',
    restPath: '/api/v1/fs/patch',
    readOnly: false,
    params: [
      { name: 'path', type: 'string', required: true, description: 'Relative file path from host root' },
      { name: 'search', type: 'string', required: true, description: 'Exact text to find' },
      { name: 'replace', type: 'string', required: true, description: 'Replacement text' },
      { name: 'replaceAll', type: 'boolean', required: false, description: 'Replace every match instead of requiring a unique match' },
    ],
    exampleArgs: { path: 'public_html/index.html', search: '<h1>Old</h1>', replace: '<h1>New</h1>' },
  },
  {
    name: 'fs_delete',
    category: 'files',
    description: 'Delete a file or directory inside the confined host root. Refuses to delete the root itself.',
    restMethod: 'DELETE',
    restPath: '/api/v1/fs/delete',
    readOnly: false,
    params: [
      { name: 'path', type: 'string', required: true, description: 'Relative file or directory path' },
      { name: 'recursive', type: 'boolean', required: false, description: 'Allow removing non-empty directories' },
    ],
    exampleArgs: { path: 'public_html/old-tmp.txt', recursive: false },
  },
  {
    name: 'cpanel_uapi',
    category: 'cpanel',
    description: 'Invoke cPanel UAPI directly (domains, SSL, databases, email, cron) without shell interpolation.',
    restMethod: 'POST',
    restPath: '/api/v1/cpanel/uapi',
    readOnly: false,
    params: [
      { name: 'module', type: 'string', required: true, description: 'UAPI module name, e.g. DomainInfo, Mysql, Email' },
      { name: 'func', type: 'string', required: true, description: 'UAPI function name, e.g. list_domains' },
      { name: 'args', type: 'object', required: false, description: 'Key-value string parameters passed to UAPI' },
    ],
    exampleArgs: { module: 'DomainInfo', func: 'list_domains', args: {} },
  },
  {
    name: 'shell_exec',
    category: 'shell',
    description: 'Execute a shell command in the confined host root with timeout and output limits. Disabled by --no-shell or --read-only.',
    restMethod: 'POST',
    restPath: '/api/v1/shell/exec',
    readOnly: false,
    requiresShell: true,
    params: [
      { name: 'command', type: 'string', required: true, description: 'Command string to run in host root' },
      { name: 'cwd', type: 'string', required: false, description: 'Optional relative subdirectory' },
      { name: 'timeoutMs', type: 'number', required: false, description: 'Timeout in ms (default 30000, max 60000)' },
    ],
    exampleArgs: { command: 'ls -la public_html' },
  },
];

export interface FikFlags {
  readOnly: boolean;
  noShell: boolean;
  allowWrite?: boolean;
  allowSudo?: boolean;
  allowRoot?: boolean;
  maxLifetime?: string;
  keepalive?: boolean;
  background?: boolean;
  port: string;
  home: string;
}

export interface AgentConfigBundle {
  tunnelUrl: string;
  mcpUrl: string;
  apiUrl: string;
  apiKey: string;
  command: string;
  flags: FikFlags;
  createdAt: string;
}

export function buildStartCommand(flags: FikFlags): string {
  const parts = ['start fik'];
  if (flags.readOnly) parts.push('--read-only');
  else if (flags.allowWrite) parts.push('--allow-write');
  if (flags.noShell && !flags.readOnly) parts.push('--no-shell');
  if (flags.allowSudo) parts.push('--allow-sudo');
  if (flags.allowRoot) parts.push('--allow-root');
  if (flags.background) parts.push('--background');
  else if (flags.keepalive) parts.push('--keepalive');
  const trimmedLifetime = (flags.maxLifetime || '').trim();
  if (trimmedLifetime && /^\d{1,4}$/.test(trimmedLifetime)) {
    const mins = Number(trimmedLifetime);
    if (mins >= 1 && mins <= 1440 && mins !== 240) {
      parts.push(`--max-lifetime ${mins}`);
    }
  }
  const trimmedPort = flags.port.trim();
  if (trimmedPort && /^\d{2,5}$/.test(trimmedPort)) {
    parts.push(`--port ${trimmedPort}`);
  }
  const trimmedHome = flags.home.trim();
  if (trimmedHome && /^[a-zA-Z0-9_./~-]+$/.test(trimmedHome)) {
    parts.push(`--home ${trimmedHome}`);
  }
  return parts.join(' ');
}

export function buildAgentPrompt(bundle: AgentConfigBundle, preset: AgentPreset = 'generic'): string {
  const accessMode = bundle.flags.readOnly
    ? 'read-only (host info, logs, processes, cron, file read/search)'
    : bundle.flags.noShell
      ? 'files + cPanel UAPI + host tools (shell disabled)'
      : 'full host control (files, cPanel UAPI, host tools, shell)';

  const presetLabel: Record<AgentPreset, string> = {
    generic: 'Configuration JSON (generic MCP):',
    claude: 'Claude Desktop / Claude Code setup:',
    cursor: 'Cursor MCP config (.cursor/mcp.json):',
    openbot: 'OpenBot MCP setup:',
  };

  if (preset === 'claude') {
    return [
      'Connect this temporary fik MCP server in Claude Code or Claude Desktop:',
      '',
      `# Claude Code one-line command:`,
      `claude mcp add --transport http fik-host ${bundle.mcpUrl} --header "Authorization: Bearer ${bundle.apiKey}"`,
      '',
      presetLabel.claude,
      JSON.stringify(buildMcpJson(bundle, 'claude'), null, 2),
      '',
      `Access Mode: ${accessMode}`,
      `REST API Base URL: ${bundle.apiUrl}`,
      'When this temporary tunnel expires, I will run `start fik` again and send the new URL and key.',
    ].join('\n');
  }

  if (preset === 'openbot') {
    return [
      'Add this MCP server using OpenBot MCP setup:',
      '',
      `Name:       fik-host`,
      `Transport:  Streamable HTTP`,
      `MCP URL:    ${bundle.mcpUrl}`,
      `API URL:    ${bundle.apiUrl}`,
      `Auth Key:   ${bundle.apiKey}`,
      `Header:     Authorization: Bearer ${bundle.apiKey}`,
      `Access:     ${accessMode}`,
      '',
      'If OpenBot asks for JSON:',
      JSON.stringify(buildMcpJson(bundle, 'openbot'), null, 2),
      '',
      'If you see HTTP 530, the tunnel expired or stopped — I will run `fik doctor` or `start fik` again.',
    ].join('\n');
  }

  return [
    'Install this temporary MCP server so you can manage my web host:',
    '',
    `MCP Endpoint (Streamable HTTP): ${bundle.mcpUrl}`,
    `REST API Base URL:              ${bundle.apiUrl}`,
    `Authorization Header:           Bearer ${bundle.apiKey}`,
    `Access Mode:                    ${accessMode}`,
    '',
    presetLabel[preset],
    JSON.stringify(buildMcpJson(bundle, preset), null, 2),
    '',
    'When this temporary Cloudflare tunnel expires, I will run `start fik` again on my host and send you the new URL and API key.',
  ].join('\n');
}

export function buildMcpJson(bundle: AgentConfigBundle, preset: AgentPreset = 'generic') {
  if (preset === 'cursor') {
    return {
      mcpServers: {
        'fik-host': {
          url: bundle.mcpUrl,
          headers: {
            Authorization: `Bearer ${bundle.apiKey}`,
          },
        },
      },
    };
  }
  return {
    mcpServers: {
      'fik-host': {
        type: 'http',
        url: bundle.mcpUrl,
        headers: {
          Authorization: `Bearer ${bundle.apiKey}`,
        },
      },
    },
  };
}

export function buildCurlExample(bundle: AgentConfigBundle): string {
  return [
    '# 1. Check host info over REST API',
    `curl -sS ${bundle.apiUrl}/host/info \\`,
    `  -H "Authorization: Bearer ${bundle.apiKey}"`,
    '',
    '# 2. List available MCP tools over Streamable HTTP',
    `curl -sS -X POST ${bundle.mcpUrl} \\`,
    `  -H "Authorization: Bearer ${bundle.apiKey}" \\`,
    '  -H "Content-Type: application/json" \\',
    `  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'`,
  ].join('\n');
}

export function filterTools(
  tools: FikToolSpec[],
  category: ToolCategory | 'all',
  query: string
): FikToolSpec[] {
  const q = query.trim().toLowerCase();
  return tools.filter((tool) => {
    if (category !== 'all' && tool.category !== category) return false;
    if (!q) return true;
    return (
      tool.name.toLowerCase().includes(q) ||
      tool.description.toLowerCase().includes(q) ||
      tool.restPath.toLowerCase().includes(q) ||
      tool.category.toLowerCase().includes(q)
    );
  });
}

export function sanitizeOrigin(rawOrigin: string): string {
  try {
    const parsed = new URL(rawOrigin);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return 'https://example.com';
    }
    if (!/^[a-zA-Z0-9.-]+(:\d{1,5})?$/.test(parsed.host)) {
      return 'https://example.com';
    }
    return `${parsed.protocol}//${parsed.host}`;
  } catch {
    return 'https://example.com';
  }
}

export function validateTryCloudflareUrl(rawUrl: string): { ok: true; url: URL } | { ok: false; error: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, error: 'Enter a valid HTTPS tunnel URL.' };
  }
  if (parsed.protocol !== 'https:') {
    return { ok: false, error: 'Only https:// Cloudflare tunnel URLs are allowed.' };
  }
  if (parsed.port && parsed.port !== '443') {
    return { ok: false, error: 'Custom ports are not allowed for tunnel checks.' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'Credentials in the URL are not allowed.' };
  }
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.trycloudflare\.com$/i.test(parsed.hostname)) {
    return {
      ok: false,
      error: 'Live proxy only connects to *.trycloudflare.com quick tunnel hostnames.',
    };
  }
  return { ok: true, url: parsed };
}

export function formatTerminalOutput(bundle: AgentConfigBundle, preset: AgentPreset = 'generic'): string {
  const baseMode = bundle.flags.readOnly
    ? 'read-only'
    : bundle.flags.noShell
      ? 'no-shell'
      : 'full';
  const tags: string[] = [];
  if (!bundle.flags.allowSudo) tags.push('no-sudo');
  if (!bundle.flags.allowRoot) tags.push('no-root');
  const modeLabel = tags.length ? `${baseMode} (${tags.join(', ')})` : baseMode;
  const localPort = bundle.flags.port.trim() || '4318';
  const homeDir = bundle.flags.home.trim() || '/home/exampleuser';
  const rawLife = Number((bundle.flags.maxLifetime || '').trim());
  const lifetimeMin = Number.isFinite(rawLife) && rawLife >= 1 && rawLife <= 1440 ? Math.floor(rawLife) : 240;
  const baseMs = Number.isFinite(Date.parse(bundle.createdAt)) ? Date.parse(bundle.createdAt) : 0;
  const expiresIso = new Date(baseMs + lifetimeMin * 60_000).toISOString();
  const border = '--------------------------------------------------------------------';
  const extraLines: string[] = [];
  if (bundle.flags.background) {
    extraLines.push('[fik] Background mode: detached via tmux (session: fik-session)');
  } else if (bundle.flags.keepalive) {
    extraLines.push('[fik] Keepalive active (silent ping every 60s). Press Ctrl+C to return to shell; fik stays running.');
  }
  const sessionLine = bundle.flags.background
    ? 'Session:  background (tmux: fik-session) — safe to close terminal'
    : 'Session:  detached — keeps running on exit (or --background)';

  return [
    `$ ${bundle.command}`,
    '[fik] Stopping previous session (if running)...',
    `[fik] Starting local API + MCP server on http://127.0.0.1:${localPort}`,
    `[fik] Mode: ${modeLabel}  |  Root: ${homeDir}`,
    '[fik] Opening temporary Cloudflare quick tunnel...',
    '[fik] Public health check: OK (HTTP 200)',
    '[fik] Public auth check: OK (HTTP 200)',
    ...extraLines,
    '',
    border,
    'fik is live. Paste this into your AI agent to install the MCP:',
    border,
    `Web UI:   ${bundle.tunnelUrl}/  (if NXDOMAIN: use 1.1.1.1 DNS or wait ~60s)`,
    'Password: <6-digit startup code>  (expires in 5m; must change on first login, min 12 chars)',
    `MCP URL:  ${bundle.mcpUrl}`,
    `API URL:  ${bundle.apiUrl}`,
    `API Key:  ${bundle.apiKey}`,
    `Header:   Authorization: Bearer ${bundle.apiKey}`,
    `Mode:     ${modeLabel}  |  Root: ${homeDir}`,
    `Expires:  ${expiresIso}  (max session lifetime)`,
    sessionLine,
    '',
    'Agent Config (JSON):',
    JSON.stringify(buildMcpJson(bundle, preset), null, 2),
    border,
    'Link expired? Just run `start fik` again for a new key & tunnel.',
    'Stop: fik stop   |   Status: fik status   |   Help: fik help   |   Check: fik doctor',
  ].join('\n');
}

const SAMPLE_SUBDOMAINS = [
  'rapid-cedar-host-4821',
  'amber-ridge-panel-9034',
  'quiet-harbor-node-2719',
  'cobalt-meadow-srv-6150',
  'silver-pine-edge-3408',
];

export function generatePreviewBundle(flags: FikFlags, seedIndex?: number): AgentConfigBundle {
  const idx =
    typeof seedIndex === 'number'
      ? Math.abs(seedIndex) % SAMPLE_SUBDOMAINS.length
      : Math.floor(Math.random() * SAMPLE_SUBDOMAINS.length);

  const bytes = new Uint8Array(18);
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.getRandomValues) {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = (idx * 37 + i * 19 + 7) % 256;
    }
  }
  const token = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  const apiKey = `fik_${token}`;
  const slug =
    typeof seedIndex === 'number'
      ? SAMPLE_SUBDOMAINS[idx]
      : `${SAMPLE_SUBDOMAINS[idx].replace(/-\d+$/, '')}-${token.slice(0, 4)}`;
  const tunnelUrl = `https://${slug}.trycloudflare.com`;

  return {
    tunnelUrl,
    mcpUrl: `${tunnelUrl}/mcp`,
    apiUrl: `${tunnelUrl}/api/v1`,
    apiKey,
    command: buildStartCommand(flags),
    flags: { ...flags },
    createdAt: new Date().toISOString(),
  };
}
