'use client';

import { useState } from 'react';
import { Play } from 'lucide-react';
import type { FikFlags } from '@/lib/fik-spec';
import { buildRpcPreset, handleDryRunRpc } from '@/lib/mcp-protocol';

type TesterMode = 'dry-run' | 'live';
type PresetKey = 'initialize' | 'tools/list' | 'host_info' | 'fs_list' | 'fs_search' | 'log_tail' | 'cpanel_uapi';

interface TesterSectionProps {
  flags: FikFlags;
}

export function TesterSection({ flags }: TesterSectionProps) {
  const [mode, setMode] = useState<TesterMode>('dry-run');
  const [tunnelUrl, setTunnelUrl] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [requestText, setRequestText] = useState(() =>
    JSON.stringify(buildRpcPreset('tools/list'), null, 2)
  );
  const [responseText, setResponseText] = useState('');
  const [errorText, setErrorText] = useState('');
  const [statusLabel, setStatusLabel] = useState('');
  const [loading, setLoading] = useState(false);

  function loadPreset(preset: PresetKey) {
    setRequestText(JSON.stringify(buildRpcPreset(preset), null, 2));
    setErrorText('');
  }

  async function handleSend() {
    setErrorText('');
    setStatusLabel('');

    let parsedPayload: unknown;
    try {
      parsedPayload = JSON.parse(requestText);
    } catch {
      setErrorText('Request body must be valid JSON.');
      return;
    }

    if (mode === 'dry-run') {
      const reply = handleDryRunRpc(parsedPayload, flags);
      setResponseText(JSON.stringify(reply, null, 2));
      setStatusLabel('Dry run · Local protocol handler');
      return;
    }

    if (!tunnelUrl.trim() || !apiKey.trim()) {
      setErrorText('Enter both your live https://*.trycloudflare.com/mcp URL and Bearer API key.');
      return;
    }

    setLoading(true);
    try {
      const res = await fetch('/api/mcp-proxy', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url: tunnelUrl.trim(),
          apiKey: apiKey.trim(),
          payload: parsedPayload,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorText(data.error || 'Request failed.');
        setResponseText('');
      } else {
        setStatusLabel(`Live tunnel · HTTP ${data.status}`);
        setResponseText(
          typeof data.response === 'string'
            ? data.response
            : JSON.stringify(data.response, null, 2)
        );
      }
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : 'Network error.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <section id="tester" className="mx-auto max-w-[1200px] border-t border-slate-200 px-4 py-12 sm:px-6">
      <div className="mb-6 flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="space-y-1">
          <h2 className="text-xl font-semibold tracking-tight text-slate-900">
            MCP request tester
          </h2>
          <p className="text-sm text-slate-600">
            Inspect JSON-RPC 2.0 responses in dry-run mode or verify your live <code className="font-mono text-xs text-slate-900">*.trycloudflare.com</code> endpoint.
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Tester mode"
          className="inline-flex items-center rounded-md border border-slate-200 bg-slate-100 p-0.5 self-start sm:self-auto"
        >
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'dry-run'}
            onClick={() => {
              setMode('dry-run');
              setErrorText('');
            }}
            className={`rounded px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
              mode === 'dry-run'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Dry Run
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'live'}
            onClick={() => {
              setMode('live');
              setErrorText('');
            }}
            className={`rounded px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
              mode === 'live'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Live Tunnel
          </button>
        </div>
      </div>

      {mode === 'live' && (
        <div className="mb-4 grid grid-cols-1 gap-3 rounded-lg border border-slate-200 bg-white p-4 sm:grid-cols-2">
          <div className="space-y-1">
            <label htmlFor="live-tunnel-url" className="block text-xs font-medium text-slate-700">
              MCP tunnel URL
            </label>
            <input
              id="live-tunnel-url"
              type="url"
              placeholder="https://your-id.trycloudflare.com/mcp"
              value={tunnelUrl}
              onChange={(e) => setTunnelUrl(e.target.value)}
              className="w-full rounded-md border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:bg-white focus:outline-none"
            />
          </div>
          <div className="space-y-1">
            <label htmlFor="live-api-key" className="block text-xs font-medium text-slate-700">
              Bearer API key (not stored)
            </label>
            <input
              id="live-api-key"
              type="password"
              autoComplete="off"
              placeholder="fik_..."
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              className="w-full rounded-md border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:bg-white focus:outline-none"
            />
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="flex flex-col overflow-hidden rounded-lg border border-slate-200 bg-white">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-3 py-2">
            <div className="flex flex-wrap items-center gap-1">
              {(
                [
                  ['initialize', 'initialize'],
                  ['tools/list', 'tools/list'],
                  ['host_info', 'host_info'],
                  ['fs_list', 'fs_list'],
                  ['fs_search', 'fs_search'],
                  ['log_tail', 'log_tail'],
                  ['cpanel_uapi', 'cpanel_uapi'],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => loadPreset(key)}
                  className="rounded px-2 py-1 font-mono text-[11px] font-medium text-slate-600 hover:bg-slate-200/70 hover:text-slate-900 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {label}
                </button>
              ))}
            </div>

            <button
              type="button"
              disabled={loading}
              onClick={handleSend}
              className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white whitespace-nowrap shrink-0 hover:bg-slate-800 disabled:opacity-60 cursor-pointer"
            >
              <Play className="h-3 w-3 shrink-0" />
              <span>{loading ? 'Sending...' : 'Send Request'}</span>
            </button>
          </div>

          <textarea
            aria-label="JSON-RPC 2.0 request payload"
            value={requestText}
            onChange={(e) => setRequestText(e.target.value)}
            rows={12}
            spellCheck={false}
            className="w-full flex-1 resize-y bg-white p-4 font-mono text-xs leading-relaxed text-slate-900 focus:outline-none"
          />
        </div>

        <div className="flex flex-col overflow-hidden rounded-lg border border-slate-800 bg-slate-950">
          <div className="flex items-center justify-between gap-2 border-b border-slate-800 px-4 py-2.5 text-xs">
            <span className="font-medium text-slate-200">Response</span>
            <span className="text-slate-400">
              {statusLabel || (mode === 'dry-run' ? 'Waiting for request' : 'Live *.trycloudflare.com only')}
            </span>
          </div>

          <div className="flex-1 overflow-auto p-4">
            {errorText ? (
              <p role="alert" className="font-mono text-xs leading-relaxed text-rose-300">
                {errorText}
              </p>
            ) : responseText ? (
              <pre
                data-testid="tester-response"
                className="font-mono text-xs leading-relaxed text-slate-100 whitespace-pre-wrap break-all sm:break-normal sm:whitespace-pre"
              >
                <code>{responseText}</code>
              </pre>
            ) : (
              <p className="text-xs text-slate-400">
                Click Send Request to inspect the JSON-RPC 2.0 response.
              </p>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
