'use client';

import { useState } from 'react';
import { ChevronDown, ChevronRight, Search } from 'lucide-react';
import { FIK_TOOLS, filterTools, type FikFlags, type ToolCategory } from '@/lib/fik-spec';

interface ToolsSectionProps {
  flags: FikFlags;
}

const CATEGORIES: Array<{ key: ToolCategory | 'all'; label: string }> = [
  { key: 'all', label: 'All' },
  { key: 'host', label: 'Host' },
  { key: 'files', label: 'Files' },
  { key: 'cpanel', label: 'cPanel' },
  { key: 'shell', label: 'Shell' },
];

export function ToolsSection({ flags }: ToolsSectionProps) {
  const [category, setCategory] = useState<ToolCategory | 'all'>('all');
  const [query, setQuery] = useState('');
  const [expanded, setExpanded] = useState<string | null>('cpanel_uapi');

  const visible = filterTools(FIK_TOOLS, category, query);

  function isEnabled(tool: (typeof FIK_TOOLS)[number]): boolean {
    if (flags.readOnly && !tool.readOnly) return false;
    if (flags.noShell && tool.requiresShell) return false;
    return true;
  }

  return (
    <section id="tools" className="mx-auto max-w-[1200px] border-t border-slate-200 px-4 py-12 sm:px-6">
      <div className="mb-6 flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="space-y-1">
          <h2 className="text-xl font-semibold tracking-tight text-slate-900">
            MCP tools and REST endpoints
          </h2>
          <p className="text-sm text-slate-600">
            Every tool is exposed on <code className="font-mono text-xs text-slate-900">/mcp</code> (JSON-RPC 2.0) and as a matching Bearer-authenticated endpoint. Defaults enable <code className="font-mono text-xs text-slate-900">no-sudo</code>, <code className="font-mono text-xs text-slate-900">no-root</code>, and root <code className="font-mono text-xs text-slate-900">read-only</code>; the operator Web UI (<code className="font-mono text-xs text-slate-900">/</code>, <code className="font-mono text-xs text-slate-900">/ui</code>) is isolated from the agent key.
          </p>
        </div>

        <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
          <div className="relative">
            <Search
              aria-hidden="true"
              className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
            />
            <input
              type="search"
              aria-label="Filter tools"
              placeholder="Search tools or paths..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className="w-full rounded-md border border-slate-200 bg-white py-1.5 pl-8 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none sm:w-52"
            />
          </div>

          <div
            role="tablist"
            aria-label="Tool category"
            className="inline-flex items-center rounded-md border border-slate-200 bg-slate-100 p-0.5"
          >
            {CATEGORIES.map((item) => (
              <button
                key={item.key}
                type="button"
                role="tab"
                aria-selected={category === item.key}
                onClick={() => setCategory(item.key)}
                className={`rounded px-2.5 py-1 text-xs font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                  category === item.key
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
        <table className="w-full border-collapse text-left text-sm">
          <thead>
            <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
              <th className="py-2.5 pl-4 pr-3">Tool</th>
              <th className="hidden py-2.5 px-3 sm:table-cell">REST endpoint</th>
              <th className="hidden py-2.5 px-3 md:table-cell">Category</th>
              <th className="hidden py-2.5 px-3 sm:table-cell">Access</th>
              <th className="py-2.5 pl-3 pr-4 text-right">Details</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {visible.length === 0 ? (
              <tr>
                <td colSpan={5} className="py-8 text-center text-sm text-slate-500">
                  No tools match your search.{' '}
                  <button
                    type="button"
                    onClick={() => {
                      setQuery('');
                      setCategory('all');
                    }}
                    className="font-medium text-slate-900 underline underline-offset-2 cursor-pointer"
                  >
                    Clear filters
                  </button>
                </td>
              </tr>
            ) : (
              visible.map((tool) => {
                const open = expanded === tool.name;
                const enabled = isEnabled(tool);
                return (
                  <tr
                    key={tool.name}
                    className="align-top transition-colors hover:bg-slate-50/70"
                  >
                    <td className="py-3 pl-4 pr-3">
                      <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                        <span className="font-mono text-xs font-semibold text-slate-900">
                          {tool.name}
                        </span>
                        <span className={`text-[11px] sm:hidden ${enabled ? 'font-medium text-emerald-700' : 'text-slate-500'}`}>
                          {enabled ? 'Enabled' : 'Blocked'}
                        </span>
                      </div>
                      <p className="mt-1 max-w-md text-xs leading-relaxed text-slate-600">
                        {tool.description}
                      </p>
                      <div className="mt-1.5 font-mono text-[11px] text-slate-500 sm:hidden">
                        {tool.restMethod} <span className="text-slate-800">{tool.restPath}</span>
                      </div>
                      {open && (
                        <div className="mt-3 space-y-2 border-t border-slate-200 pt-3">
                          <div className="text-xs font-medium text-slate-700">Parameters</div>
                          {tool.params.length === 0 ? (
                            <p className="text-xs text-slate-500">No parameters required.</p>
                          ) : (
                            <ul className="space-y-1 text-xs text-slate-600">
                              {tool.params.map((p) => (
                                <li key={p.name}>
                                  <code className="font-mono font-medium text-slate-900">
                                    {p.name}
                                  </code>{' '}
                                  <span className="text-slate-400">
                                    {p.type} · {p.required ? 'required' : 'optional'}
                                  </span>{' '}
                                  — {p.description}
                                </li>
                              ))}
                            </ul>
                          )}
                          <pre className="mt-2 overflow-x-auto rounded-md bg-slate-950 p-2.5 font-mono text-[11px] leading-relaxed text-slate-100">
                            <code>{JSON.stringify(tool.exampleArgs, null, 2)}</code>
                          </pre>
                        </div>
                      )}
                    </td>
                    <td className="hidden py-3 px-3 whitespace-nowrap sm:table-cell">
                      <span className="font-mono text-xs text-slate-500">{tool.restMethod}</span>{' '}
                      <code className="font-mono text-xs text-slate-900">{tool.restPath}</code>
                    </td>
                    <td className="hidden py-3 px-3 text-xs capitalize text-slate-600 md:table-cell">
                      {tool.category}
                    </td>
                    <td className="hidden py-3 px-3 text-xs whitespace-nowrap sm:table-cell">
                      <span className={enabled ? 'font-medium text-emerald-700' : 'text-slate-500'}>
                        {enabled ? 'Enabled' : 'Blocked by flag'}
                      </span>
                    </td>
                    <td className="py-3 pl-3 pr-4 text-right whitespace-nowrap">
                      <button
                        type="button"
                        aria-expanded={open}
                        aria-label={`${open ? 'Hide' : 'Show'} details for ${tool.name}`}
                        onClick={() => setExpanded(open ? null : tool.name)}
                        className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 hover:text-slate-900 cursor-pointer"
                      >
                        {open ? (
                          <ChevronDown className="h-3.5 w-3.5" />
                        ) : (
                          <ChevronRight className="h-3.5 w-3.5" />
                        )}
                        <span>{open ? 'Hide' : 'Schema'}</span>
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
