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

export const FIK_VERSION = '1.0.0';
export const FIK_REPO_URL = 'https://github.com/Andijabir/Fik';
export const FIK_RAW_BASE = 'https://raw.githubusercontent.com/Andijabir/Fik/main';

export const FIK_TOOLS: FikToolSpec[] = [
  {
    name: 'host_info',
    category: 'host',
    description: 'Return OS, hostname, Node version, home directory, disk usage, and active permission mode.',
    restMethod: 'GET',
    restPath: '/api/v1/host/info',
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
  if (flags.noShell && !flags.readOnly) parts.push('--no-shell');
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

export function buildAgentPrompt(bundle: AgentConfigBundle): string {
  const accessMode = bundle.flags.readOnly
    ? 'read-only (files & host info only)'
    : bundle.flags.noShell
      ? 'files + cPanel UAPI (shell disabled)'
      : 'full host control (files, cPanel UAPI, shell)';

  return [
    'Install this temporary MCP server so you can manage my web host:',
    '',
    `MCP Endpoint (Streamable HTTP): ${bundle.mcpUrl}`,
    `REST API Base URL:              ${bundle.apiUrl}`,
    `Authorization Header:           Bearer ${bundle.apiKey}`,
    `Access Mode:                    ${accessMode}`,
    '',
    'Configuration JSON (Claude Desktop / Cursor / Windsurf / generic MCP):',
    JSON.stringify(buildMcpJson(bundle), null, 2),
    '',
    'When this temporary Cloudflare tunnel expires, I will run `start fik` again on my host and send you the new URL and API key.',
  ].join('\n');
}

export function buildMcpJson(bundle: AgentConfigBundle) {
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

export function formatTerminalOutput(bundle: AgentConfigBundle): string {
  const modeLabel = bundle.flags.readOnly
    ? 'read-only'
    : bundle.flags.noShell
      ? 'no-shell'
      : 'full';
  const localPort = bundle.flags.port.trim() || '4318';
  const homeDir = bundle.flags.home.trim() || '/home/exampleuser';
  const border = '--------------------------------------------------------------------';

  return [
    `$ ${bundle.command}`,
    '[fik] Stopping previous session (if running)...',
    `[fik] Starting local API + MCP server on http://127.0.0.1:${localPort}`,
    `[fik] Mode: ${modeLabel}  |  Root: ${homeDir}`,
    '[fik] Opening temporary Cloudflare quick tunnel...',
    '',
    border,
    'fik is live. Paste this into your AI agent to install the MCP:',
    border,
    `MCP URL:  ${bundle.mcpUrl}`,
    `API URL:  ${bundle.apiUrl}`,
    `API Key:  ${bundle.apiKey}`,
    `Header:   Authorization: Bearer ${bundle.apiKey}`,
    '',
    'Agent Config (JSON):',
    JSON.stringify(buildMcpJson(bundle), null, 2),
    border,
    'Link expired? Just run `start fik` again for a new key & tunnel.',
    'Stop anytime with: fik stop   |   Check status with: fik status',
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
