import { FIK_TOOLS, FIK_VERSION, type FikFlags } from './fik-spec';

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id: number | string | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: number | string | null;
  result?: unknown;
  error?: { code: number; message: string };
}

export function buildRpcPreset(
  preset: 'initialize' | 'tools/list' | 'host_info' | 'fs_list' | 'cpanel_uapi'
): JsonRpcRequest {
  switch (preset) {
    case 'initialize':
      return {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          clientInfo: { name: 'fik-tester', version: '1.0.0' },
          capabilities: {},
        },
      };
    case 'tools/list':
      return {
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/list',
      };
    case 'host_info':
      return {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'host_info', arguments: {} },
      };
    case 'fs_list':
      return {
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: { name: 'fs_list', arguments: { path: 'public_html' } },
      };
    case 'cpanel_uapi':
      return {
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: {
          name: 'cpanel_uapi',
          arguments: { module: 'DomainInfo', func: 'list_domains', args: {} },
        },
      };
  }
}

export function handleDryRunRpc(raw: unknown, flags: FikFlags): JsonRpcResponse {
  if (!raw || typeof raw !== 'object' || (raw as JsonRpcRequest).jsonrpc !== '2.0') {
    return {
      jsonrpc: '2.0',
      id: null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request.' },
    };
  }

  const req = raw as JsonRpcRequest;
  const id = req.id ?? null;
  const mode = flags.readOnly ? 'read-only' : flags.noShell ? 'no-shell' : 'full';
  const home = flags.home.trim() || '/home/exampleuser';

  if (req.method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2025-03-26',
        capabilities: { tools: {} },
        serverInfo: { name: 'fik-host', version: FIK_VERSION },
      },
    };
  }

  if (req.method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (req.method === 'tools/list') {
    const activeTools = FIK_TOOLS.filter((tool) => {
      if (flags.readOnly && !tool.readOnly) return false;
      if (flags.noShell && tool.requiresShell) return false;
      return true;
    }).map((tool) => ({
      name: tool.name,
      description: tool.description,
      inputSchema: {
        type: 'object',
        properties: Object.fromEntries(
          tool.params.map((p) => [p.name, { type: p.type, description: p.description }])
        ),
        required: tool.params.filter((p) => p.required).map((p) => p.name),
      },
    }));
    return { jsonrpc: '2.0', id, result: { tools: activeTools } };
  }

  if (req.method === 'tools/call') {
    const params = req.params || {};
    const toolName = String(params.name || '');
    const args = (params.arguments && typeof params.arguments === 'object'
      ? params.arguments
      : {}) as Record<string, unknown>;

    const spec = FIK_TOOLS.find((t) => t.name === toolName);
    if (!spec) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: `Unknown tool: ${toolName}` }],
        },
      };
    }

    if (flags.readOnly && !spec.readOnly) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: `${toolName} is blocked in --read-only mode.` }],
        },
      };
    }

    if (flags.noShell && spec.requiresShell) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: 'shell_exec is disabled in --no-shell mode.' }],
        },
      };
    }

    let sampleOutput: unknown;
    switch (toolName) {
      case 'host_info':
        sampleOutput = {
          hostname: 'host12.example-cpanel.net',
          platform: 'linux',
          arch: 'x64',
          node: 'v20.18.0',
          home,
          mode,
          previewNote: 'Dry-run sample response. Connect a live trycloudflare.com URL to query your host.',
        };
        break;
      case 'fs_list':
        sampleOutput = {
          path: String(args.path || 'public_html'),
          entries: [
            { name: 'index.html', type: 'file', size: 1428 },
            { name: 'wp-config.php', type: 'file', size: 3209 },
            { name: 'assets', type: 'dir', size: 4096 },
            { name: '.htaccess', type: 'file', size: 612 },
          ],
        };
        break;
      case 'fs_read':
        sampleOutput = {
          path: String(args.path || 'public_html/index.html'),
          content: '<!doctype html><html><body><h1>Live on cPanel</h1></body></html>',
        };
        break;
      case 'cpanel_uapi':
        sampleOutput = {
          ok: true,
          result: {
            module: String(args.module || 'DomainInfo'),
            func: String(args.func || 'list_domains'),
            data: {
              main_domain: 'example.com',
              addon_domains: ['shop.example.com'],
              sub_domains: ['api.example.com'],
            },
          },
        };
        break;
      default:
        sampleOutput = { ok: true, tool: toolName, args, dryRun: true };
    }

    return {
      jsonrpc: '2.0',
      id,
      result: {
        content: [{ type: 'text', text: JSON.stringify(sampleOutput, null, 2) }],
      },
    };
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${req.method}` },
  };
}
