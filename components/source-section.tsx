'use client';

import { useState } from 'react';
import { Download } from 'lucide-react';
import { CopyButton } from './copy-button';

type SourceTab = 'cli' | 'python' | 'ruby' | 'go' | 'install' | 'uninstall' | 'start' | 'uninstall-shim';

interface SourceSectionProps {
  cliScript: string;
  pythonScript: string;
  rubyScript: string;
  goScript: string;
  installScript: string;
  uninstallScript: string;
  shimScript: string;
  uninstallShimScript: string;
}

function triggerDownload(filename: string, content: string) {
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function SourceSection({
  cliScript,
  pythonScript,
  rubyScript,
  goScript,
  installScript,
  uninstallScript,
  shimScript,
  uninstallShimScript,
}: SourceSectionProps) {
  const [tab, setTab] = useState<SourceTab>('cli');

  const entries: Record<
    SourceTab,
    { filename: string; note: string; content: string; downloadHref?: string }
  > = {
    cli: {
      filename: 'fik.mjs',
      note: 'Zero-dependency Node.js 18+ CLI server and tunnel manager',
      content: cliScript,
      downloadHref: '/api/cli?download=1',
    },
    python: {
      filename: 'fik.py',
      note: 'Zero-dependency Python 3.8+ stdlib CLI server and tunnel manager',
      content: pythonScript,
    },
    ruby: {
      filename: 'fik.rb',
      note: 'Zero-dependency Ruby 2.7+ stdlib CLI server and tunnel manager',
      content: rubyScript,
    },
    go: {
      filename: 'main.go',
      note: 'Zero-dependency Go 1.21+ static binary source (cmd/fik/main.go)',
      content: goScript,
    },
    install: {
      filename: 'install.sh',
      note: 'POSIX installer auto-selecting Go, Node.js, Python, or Ruby',
      content: installScript,
      downloadHref: '/api/install.sh',
    },
    uninstall: {
      filename: 'uninstall.sh',
      note: 'One-line uninstaller stopping active sessions and removing fik files',
      content: uninstallScript,
      downloadHref: '/api/uninstall.sh',
    },
    start: {
      filename: 'start',
      note: 'Lightweight wrapper allowing "start fik" in the host shell',
      content: shimScript,
      downloadHref: '/api/start-shim',
    },
    'uninstall-shim': {
      filename: 'uninstall',
      note: 'Lightweight wrapper allowing "uninstall fik" in the host shell',
      content: uninstallShimScript,
      downloadHref: '/api/uninstall-shim',
    },
  };

  const active = entries[tab];
  const lineCount = active.content ? active.content.split('\n').length : 0;

  return (
    <section id="source" className="mx-auto max-w-[1200px] border-t border-slate-200 px-4 py-12 sm:px-6">
      <div className="mb-6 flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div className="space-y-1">
          <h2 className="text-xl font-semibold tracking-tight text-slate-900">
            CLI source code
          </h2>
          <p className="max-w-md text-sm text-slate-600">
            Audit what runs on your host before installing. Zero external packages across Node.js, Python, Ruby, and Go.
          </p>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <div
            role="tablist"
            aria-label="Source file"
            className="flex flex-wrap items-center rounded-md border border-slate-200 bg-slate-100 p-0.5 lg:flex-nowrap"
          >
            {(
              [
                ['cli', 'fik.mjs'],
                ['python', 'fik.py'],
                ['ruby', 'fik.rb'],
                ['go', 'main.go'],
                ['install', 'install.sh'],
                ['uninstall', 'uninstall.sh'],
                ['start', 'start'],
                ['uninstall-shim', 'uninstall'],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                role="tab"
                aria-selected={tab === key}
                onClick={() => setTab(key)}
                className={`rounded px-2.5 py-1 text-xs font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                  tab === key
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-950">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-4 py-2.5">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="font-mono font-medium text-slate-100">{active.filename}</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">{lineCount} lines</span>
            <span aria-hidden="true" className="hidden sm:inline">·</span>
            <span className="hidden sm:inline">{active.note}</span>
          </div>
          <div className="flex items-center gap-2">
            <CopyButton text={active.content} variant="dark" ariaLabel={`Copy ${active.filename}`} />
            {active.downloadHref ? (
              <a
                href={active.downloadHref}
                download={active.filename}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-100 whitespace-nowrap shrink-0 transition-colors hover:bg-slate-700"
              >
                <Download className="h-3.5 w-3.5 shrink-0" />
                <span>Download</span>
              </a>
            ) : (
              <button
                type="button"
                onClick={() => triggerDownload(active.filename, active.content)}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-100 whitespace-nowrap shrink-0 transition-colors hover:bg-slate-700 cursor-pointer"
              >
                <Download className="h-3.5 w-3.5 shrink-0" />
                <span>Download</span>
              </button>
            )}
          </div>
        </div>

        <pre className="max-h-[420px] overflow-auto p-4 font-mono text-xs leading-relaxed text-slate-200">
          <code>{active.content}</code>
        </pre>
      </div>
    </section>
  );
}
