'use client';

import { useState } from 'react';
import { RefreshCw } from 'lucide-react';
import {
  FIK_RAW_BASE,
  buildAgentPrompt,
  buildCurlExample,
  buildMcpJson,
  buildStartCommand,
  formatTerminalOutput,
  type AgentConfigBundle,
  type AgentPreset,
  type FikFlags,
  type FikRuntime,
} from '@/lib/fik-spec';
import { CopyButton } from './copy-button';

type PreviewTab = 'terminal' | 'prompt' | 'json' | 'curl';

interface QuickstartSectionProps {
  flags: FikFlags;
  onFlagsChange: (next: FikFlags) => void;
  bundle: AgentConfigBundle;
  onRegenerate: () => void;
}

export function QuickstartSection({
  flags,
  onFlagsChange,
  bundle,
  onRegenerate,
}: QuickstartSectionProps) {
  const [tab, setTab] = useState<PreviewTab>('terminal');
  const [installTab, setInstallTab] = useState<'one-line' | 'manual' | 'uninstall'>('one-line');
  const [runtime, setRuntime] = useState<FikRuntime>('auto');
  const [agentPreset, setAgentPreset] = useState<AgentPreset>('generic');

  const startCmd = buildStartCommand(flags);
  const envPrefix = runtime === 'auto' ? '' : `FIK_RUNTIME=${runtime} `;
  const curlBase = 'curl -4 -fSL --show-error --connect-timeout 10 --max-time 60';
  const oneLineInstall = `${curlBase} ${FIK_RAW_BASE}/install.sh | ${envPrefix}bash`;
  const manualScript = runtime === 'python' ? 'fik.py' : runtime === 'ruby' ? 'fik.rb' : 'fik.mjs';
  const manualInstall =
    runtime === 'go'
      ? [
          `# Download the prebuilt Go binary for your platform (replace linux-amd64 if needed):`,
          `mkdir -p ~/.local/bin`,
          `${curlBase} https://github.com/Andijabir/Fik/releases/latest/download/fik-linux-amd64 -o ~/.local/bin/fik && chmod +x ~/.local/bin/fik`,
          `${curlBase} ${FIK_RAW_BASE}/start -o ~/.local/bin/start && chmod +x ~/.local/bin/start`,
          `${curlBase} ${FIK_RAW_BASE}/uninstall -o ~/.local/bin/uninstall && chmod +x ~/.local/bin/uninstall`,
          `export PATH="$HOME/.local/bin:$PATH"`,
        ].join('\n')
      : [
          `mkdir -p ~/.local/bin`,
          `${curlBase} ${FIK_RAW_BASE}/${manualScript} -o ~/.local/bin/fik && chmod +x ~/.local/bin/fik`,
          `${curlBase} ${FIK_RAW_BASE}/start -o ~/.local/bin/start && chmod +x ~/.local/bin/start`,
          `${curlBase} ${FIK_RAW_BASE}/uninstall -o ~/.local/bin/uninstall && chmod +x ~/.local/bin/uninstall`,
          `export PATH="$HOME/.local/bin:$PATH"`,
        ].join('\n');
  const uninstallText = [
    `uninstall fik`,
    `# or one-line uninstall:`,
    `${curlBase} ${FIK_RAW_BASE}/uninstall.sh | bash`,
  ].join('\n');

  const activeInstallText =
    installTab === 'one-line'
      ? oneLineInstall
      : installTab === 'manual'
        ? manualInstall
        : uninstallText;

  const activePreviewText =
    tab === 'terminal'
      ? formatTerminalOutput(bundle, agentPreset)
      : tab === 'prompt'
        ? buildAgentPrompt(bundle, agentPreset)
        : tab === 'json'
          ? JSON.stringify(buildMcpJson(bundle, agentPreset), null, 2)
          : buildCurlExample(bundle);

  const copyPayload =
    tab === 'terminal' ? buildAgentPrompt(bundle, agentPreset) : activePreviewText;
  const copyLabel =
    tab === 'terminal' || tab === 'prompt' ? 'Copy for Agent' : 'Copy Output';

  return (
    <section id="quickstart" className="mx-auto max-w-[1200px] px-4 py-8 sm:px-6 lg:py-10">
      <div className="grid grid-cols-1 gap-8 lg:grid-cols-12 lg:items-start">
        {/* Left: Headline, install steps, runtime flags */}
        <div className="flex flex-col gap-6 lg:col-span-5">
          <div className="space-y-4">
            <h1
              className="text-3xl font-semibold tracking-tight text-slate-900 sm:text-4xl"
              style={{ textWrap: 'balance' }}
            >
              Expose any web host as an MCP server
            </h1>
            <p className="max-w-xl text-[15px] leading-relaxed text-slate-600">
              Install the zero-dependency CLI in your cPanel, Plesk, or Linux host terminal and run{' '}
              <code className="rounded bg-slate-200/70 px-1.5 py-0.5 font-mono text-[13px] text-slate-900">
                start fik
              </code>
              . It launches a local API, MCP server, and temporary Cloudflare Tunnel. When a link expires, run it again for a fresh key and URL.
            </p>
          </div>

          <div className="space-y-5 border-t border-slate-200 pt-5">
            {/* Step 01 */}
            <div className="space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-slate-900">
                  01. Install in your host terminal
                </h2>
                <div
                  role="tablist"
                  aria-label="Install method"
                  className="inline-flex items-center rounded-md border border-slate-200 bg-slate-100 p-0.5"
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={installTab === 'one-line'}
                    onClick={() => setInstallTab('one-line')}
                    className={`rounded px-2.5 py-1 text-xs font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                      installTab === 'one-line'
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    One-line
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={installTab === 'manual'}
                    onClick={() => setInstallTab('manual')}
                    className={`rounded px-2.5 py-1 text-xs font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                      installTab === 'manual'
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    Manual
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={installTab === 'uninstall'}
                    onClick={() => setInstallTab('uninstall')}
                    className={`rounded px-2.5 py-1 text-xs font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                      installTab === 'uninstall'
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    Uninstall
                  </button>
                </div>
              </div>
              {installTab !== 'uninstall' && (
                <div className="flex flex-wrap items-center gap-1.5" role="radiogroup" aria-label="Runtime">
                  <span className="text-[11px] font-medium text-slate-500 mr-1">Runtime:</span>
                  {(
                    [
                      ['auto', 'Auto'],
                      ['node', 'Node.js'],
                      ['python', 'Python'],
                      ['ruby', 'Ruby'],
                      ['go', 'Go'],
                    ] as const
                  ).map(([key, label]) => (
                    <button
                      key={key}
                      type="button"
                      role="radio"
                      aria-checked={runtime === key}
                      onClick={() => setRuntime(key)}
                      className={`rounded border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                        runtime === key
                          ? 'border-slate-900 bg-slate-900 text-white'
                          : 'border-slate-200 bg-white text-slate-600 hover:border-slate-300 hover:text-slate-900'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              )}
              <div className="flex items-start justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950 p-3">
                <pre className="min-w-0 flex-1 overflow-x-auto pb-1 font-mono text-[11.5px] leading-relaxed text-slate-100">
                  <code>{activeInstallText}</code>
                </pre>
                <CopyButton
                  text={installTab === 'uninstall' ? `${curlBase} ${FIK_RAW_BASE}/uninstall.sh | bash` : activeInstallText}
                  variant="dark"
                  ariaLabel={installTab === 'uninstall' ? 'Copy uninstall command' : 'Copy install command'}
                />
              </div>
              <p className="text-xs text-slate-500">
                {installTab === 'uninstall'
                  ? 'Stops any running tunnel and removes ~/.fik and fik shims'
                  : 'Uses IPv4 (curl -4) first for cPanel hosts · Auto-selects Go, Node 18+, Python 3.8+, or Ruby 2.7+'}
              </p>
            </div>

            {/* Step 02 */}
            <div className="space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-slate-900">
                  02. Run or renew the tunnel
                </h2>
                <span className="text-xs text-slate-500">Same command rotates key</span>
              </div>
              <div className="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950 px-3 py-2.5">
                <code className="min-w-0 flex-1 truncate font-mono text-xs text-slate-100">
                  $ {startCmd}
                </code>
                <CopyButton
                  text={startCmd}
                  variant="dark"
                  ariaLabel="Copy start fik command"
                />
              </div>
            </div>

            {/* Runtime Flags */}
            <div className="space-y-3 rounded-lg border border-slate-200 bg-white p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-800">Optional flags</span>
                <span className="text-xs text-slate-500">Updates command and preview</span>
              </div>
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <label className="flex items-start gap-2 rounded-md border border-slate-100 bg-slate-50/70 p-2.5 text-xs text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={Boolean(flags.background)}
                    onChange={(e) =>
                      onFlagsChange({
                        ...flags,
                        background: e.target.checked,
                        keepalive: e.target.checked ? false : flags.keepalive,
                      })
                    }
                    className="mt-0.5 h-4 w-4 shrink-0 rounded border-slate-300 accent-slate-900"
                  />
                  <span className="space-y-0.5">
                    <span className="block font-mono font-medium text-slate-900">--background</span>
                    <span className="block text-[11px] leading-snug text-slate-500">
                      Runs detached (tmux/screen/nohup) so fik stays live if your terminal closes or times out.
                    </span>
                  </span>
                </label>
                <label className={`flex items-start gap-2 rounded-md border border-slate-100 bg-slate-50/70 p-2.5 text-xs text-slate-700 cursor-pointer${flags.background ? ' opacity-60' : ''}`}>
                  <input
                    type="checkbox"
                    checked={Boolean(flags.keepalive) && !flags.background}
                    disabled={Boolean(flags.background)}
                    onChange={(e) =>
                      onFlagsChange({
                        ...flags,
                        keepalive: e.target.checked,
                        background: e.target.checked ? false : flags.background,
                      })
                    }
                    className="mt-0.5 h-4 w-4 shrink-0 rounded border-slate-300 accent-slate-900 disabled:opacity-50"
                  />
                  <span className="space-y-0.5">
                    <span className="block font-mono font-medium text-slate-900">--keepalive</span>
                    <span className="block text-[11px] leading-snug text-slate-500">
                      Keeps this terminal open with a silent ping every 60s (Ctrl+C leaves fik running).
                    </span>
                  </span>
                </label>
                <label className={`flex items-start gap-2 rounded-md border border-slate-100 bg-slate-50/70 p-2.5 text-xs text-slate-700 cursor-pointer${flags.readOnly ? ' opacity-60' : ''}`}>
                  <input
                    type="checkbox"
                    checked={flags.noShell || flags.readOnly}
                    disabled={flags.readOnly}
                    onChange={(e) =>
                      onFlagsChange({ ...flags, noShell: e.target.checked })
                    }
                    className="mt-0.5 h-4 w-4 shrink-0 rounded border-slate-300 accent-slate-900 disabled:opacity-50"
                  />
                  <span className="space-y-0.5">
                    <span className="block font-mono font-medium text-slate-900">--no-shell</span>
                    <span className="block text-[11px] leading-snug text-slate-500">
                      Allows file edits and cPanel UAPI, but blocks shell commands (shell_exec).
                    </span>
                  </span>
                </label>
                <label className="flex items-start gap-2 rounded-md border border-slate-100 bg-slate-50/70 p-2.5 text-xs text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={flags.readOnly}
                    onChange={(e) =>
                      onFlagsChange({
                        ...flags,
                        readOnly: e.target.checked,
                        allowWrite: e.target.checked ? false : flags.allowWrite,
                        noShell: e.target.checked ? true : flags.noShell,
                      })
                    }
                    className="mt-0.5 h-4 w-4 shrink-0 rounded border-slate-300 accent-slate-900"
                  />
                  <span className="space-y-0.5">
                    <span className="block font-mono font-medium text-slate-900">--read-only</span>
                    <span className="block text-[11px] leading-snug text-slate-500">
                      Inspect only. Blocks edits, deletes, cPanel changes, and shell commands.
                    </span>
                  </span>
                </label>
                <label className={`flex items-start gap-2 rounded-md border border-slate-100 bg-slate-50/70 p-2.5 text-xs text-slate-700 cursor-pointer${flags.readOnly ? ' opacity-60' : ''}`}>
                  <input
                    type="checkbox"
                    checked={Boolean(flags.allowWrite) && !flags.readOnly}
                    disabled={flags.readOnly}
                    onChange={(e) =>
                      onFlagsChange({
                        ...flags,
                        allowWrite: e.target.checked,
                        readOnly: e.target.checked ? false : flags.readOnly,
                      })
                    }
                    className="mt-0.5 h-4 w-4 shrink-0 rounded border-slate-300 accent-slate-900 disabled:opacity-50"
                  />
                  <span className="space-y-0.5">
                    <span className="block font-mono font-medium text-slate-900">--allow-write</span>
                    <span className="block text-[11px] leading-snug text-slate-500">
                      Allow writes, deletes, and shell when started as root (default is read-only).
                    </span>
                  </span>
                </label>
                <label className="flex items-start gap-2 rounded-md border border-slate-100 bg-slate-50/70 p-2.5 text-xs text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={Boolean(flags.allowSudo)}
                    onChange={(e) =>
                      onFlagsChange({ ...flags, allowSudo: e.target.checked })
                    }
                    className="mt-0.5 h-4 w-4 shrink-0 rounded border-slate-300 accent-slate-900"
                  />
                  <span className="space-y-0.5">
                    <span className="block font-mono font-medium text-slate-900">--allow-sudo</span>
                    <span className="block text-[11px] leading-snug text-slate-500">
                      Override default no-sudo block to permit sudo-class shell commands.
                    </span>
                  </span>
                </label>
                <label className="flex items-start gap-2 rounded-md border border-slate-100 bg-slate-50/70 p-2.5 text-xs text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={Boolean(flags.allowRoot)}
                    onChange={(e) =>
                      onFlagsChange({ ...flags, allowRoot: e.target.checked })
                    }
                    className="mt-0.5 h-4 w-4 shrink-0 rounded border-slate-300 accent-slate-900"
                  />
                  <span className="space-y-0.5">
                    <span className="block font-mono font-medium text-slate-900">--allow-root</span>
                    <span className="block text-[11px] leading-snug text-slate-500">
                      Disable default privilege drop to nobody when running as root.
                    </span>
                  </span>
                </label>
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="space-y-1">
                  <label htmlFor="flag-port" className="block text-xs text-slate-600">
                    Local port (optional)
                  </label>
                  <input
                    id="flag-port"
                    type="text"
                    inputMode="numeric"
                    placeholder="Auto"
                    value={flags.port}
                    onChange={(e) =>
                      onFlagsChange({
                        ...flags,
                        port: e.target.value.replace(/[^\d]/g, '').slice(0, 5),
                      })
                    }
                    className="w-full rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:bg-white focus:outline-none"
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="flag-lifetime" className="block text-xs text-slate-600">
                    Max lifetime (min)
                  </label>
                  <input
                    id="flag-lifetime"
                    type="text"
                    inputMode="numeric"
                    placeholder="240"
                    value={flags.maxLifetime ?? ''}
                    onChange={(e) =>
                      onFlagsChange({
                        ...flags,
                        maxLifetime: e.target.value.replace(/[^\d]/g, '').slice(0, 4),
                      })
                    }
                    className="w-full rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:bg-white focus:outline-none"
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="flag-home" className="block text-xs text-slate-600">
                    Root directory (optional)
                  </label>
                  <input
                    id="flag-home"
                    type="text"
                    placeholder="$HOME"
                    value={flags.home}
                    onChange={(e) => onFlagsChange({ ...flags, home: e.target.value })}
                    className="w-full rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:bg-white focus:outline-none"
                  />
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Right: Interactive Terminal & Agent Output Preview */}
        <div className="flex flex-col overflow-hidden rounded-lg border border-slate-800 bg-slate-950 lg:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-4 py-3">
            <div
              role="tablist"
              aria-label="Output format"
              className="flex flex-wrap items-center gap-1"
            >
              {(
                [
                  ['terminal', 'Terminal'],
                  ['prompt', 'Agent Prompt'],
                  ['json', 'MCP JSON'],
                  ['curl', 'cURL'],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  role="tab"
                  aria-selected={tab === key}
                  onClick={() => setTab(key)}
                  className={`rounded-md px-2.5 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                    tab === key
                      ? 'bg-slate-800 text-white'
                      : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={onRegenerate}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 whitespace-nowrap shrink-0 transition-colors hover:bg-slate-800 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-400"
              >
                <RefreshCw className="h-3.5 w-3.5 shrink-0" />
                <span>Simulate Restart</span>
              </button>
              <CopyButton text={copyPayload} label={copyLabel} variant="inverted" />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-slate-900/50 px-4 py-2">
            <div className="flex flex-wrap items-center gap-1.5" role="radiogroup" aria-label="Agent preset">
              <span className="text-[11px] text-slate-400 mr-1">Agent preset:</span>
              {(
                [
                  ['generic', 'Generic'],
                  ['claude', 'Claude'],
                  ['cursor', 'Cursor'],
                  ['openbot', 'OpenBot'],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  role="radio"
                  aria-checked={agentPreset === key}
                  onClick={() => setAgentPreset(key)}
                  className={`rounded px-2 py-0.5 text-[11px] font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                    agentPreset === key
                      ? 'bg-slate-100 text-slate-900'
                      : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
            <span className="font-mono text-[11px] text-slate-500">fik doctor</span>
          </div>

          <div className="flex-1 overflow-auto p-4 sm:p-5">
            <pre
              data-testid="terminal-preview"
              className="font-mono text-[11.5px] leading-5 text-slate-100 whitespace-pre-wrap break-words"
            >
              <code>{activePreviewText}</code>
            </pre>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 px-4 py-2.5 text-xs text-slate-400">
            <span>
              03. Paste this block into your AI agent · Interactive sample output
            </span>
            <span className="font-mono tabular-nums text-slate-300">
              {bundle.apiKey.slice(0, 14)}…
            </span>
          </div>
        </div>
      </div>
    </section>
  );
}
