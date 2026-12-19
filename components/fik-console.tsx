'use client';

import { useState } from 'react';
import { Download } from 'lucide-react';
import { motion, MotionConfig } from 'motion/react';
import {
  FIK_REPO_URL,
  FIK_VERSION,
  buildStartCommand,
  generatePreviewBundle,
  type AgentConfigBundle,
  type FikFlags,
} from '@/lib/fik-spec';
import { QuickstartSection } from './quickstart-section';
import { ToolsSection } from './tools-section';
import { SourceSection } from './source-section';
import { TesterSection } from './tester-section';
import { TroubleshootingSection } from './troubleshooting-section';

interface FikConsoleProps {
  cliScript: string;
  pythonScript: string;
  rubyScript: string;
  goScript: string;
  installScript: string;
  uninstallScript: string;
  shimScript: string;
  uninstallShimScript: string;
  initialBundle: AgentConfigBundle;
}

const DEFAULT_FLAGS: FikFlags = {
  readOnly: false,
  noShell: false,
  keepalive: false,
  background: false,
  port: '',
  home: '',
};

export function FikConsole({
  cliScript,
  pythonScript,
  rubyScript,
  goScript,
  installScript,
  uninstallScript,
  shimScript,
  uninstallShimScript,
  initialBundle,
}: FikConsoleProps) {
  const [flags, setFlags] = useState<FikFlags>(DEFAULT_FLAGS);
  const [bundle, setBundle] = useState<AgentConfigBundle>(initialBundle);

  function handleFlagsChange(next: FikFlags) {
    setFlags(next);
    setBundle((prev) => ({
      ...prev,
      flags: { ...next },
      command: buildStartCommand(next),
    }));
  }

  function handleRegenerate() {
    setBundle(generatePreviewBundle(flags));
  }

  return (
    <MotionConfig reducedMotion="user">
      <div className="min-h-screen bg-[#F8FAFC] text-slate-900">
        {/* Strict 3-zone top bar */}
        <header className="sticky top-0 z-20 border-b border-slate-200 bg-white/95 backdrop-blur-sm">
          <div className="mx-auto flex h-14 max-w-[1200px] items-center justify-between gap-8 px-4 sm:px-6">
            <a
              href="#quickstart"
              className="font-mono text-base font-semibold tracking-tight text-slate-900 whitespace-nowrap shrink-0"
            >
              fik
            </a>

            <nav
              aria-label="Primary"
              className="hidden items-center gap-6 text-sm font-medium text-slate-600 md:flex"
            >
              <a
                href="#quickstart"
                className="whitespace-nowrap shrink-0 hover:text-slate-900 hover:underline underline-offset-4 transition-colors"
              >
                Quickstart
              </a>
              <a
                href="#tools"
                className="whitespace-nowrap shrink-0 hover:text-slate-900 hover:underline underline-offset-4 transition-colors"
              >
                MCP Tools
              </a>
              <a
                href="#source"
                className="whitespace-nowrap shrink-0 hover:text-slate-900 hover:underline underline-offset-4 transition-colors"
              >
                CLI Source
              </a>
              <a
                href="#tester"
                className="whitespace-nowrap shrink-0 hover:text-slate-900 hover:underline underline-offset-4 transition-colors"
              >
                Live Test
              </a>
              <a
                href="#troubleshooting"
                className="whitespace-nowrap shrink-0 hover:text-slate-900 hover:underline underline-offset-4 transition-colors"
              >
                Troubleshooting
              </a>
              <a
                href={FIK_REPO_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="whitespace-nowrap shrink-0 hover:text-slate-900 hover:underline underline-offset-4 transition-colors"
              >
                GitHub
              </a>
            </nav>

            <a
              href="/api/cli?download=1"
              download="fik.mjs"
              className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3.5 py-2 text-xs font-medium text-white whitespace-nowrap shrink-0 transition-colors hover:bg-slate-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 focus-visible:ring-offset-2"
            >
              <Download className="h-3.5 w-3.5 shrink-0" />
              <span>Download CLI</span>
            </a>
          </div>
        </header>

        <motion.main
          initial={{ opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.2, ease: [0.16, 1, 0.3, 1] }}
        >
          <QuickstartSection
            flags={flags}
            onFlagsChange={handleFlagsChange}
            bundle={bundle}
            onRegenerate={handleRegenerate}
          />
          <ToolsSection flags={flags} />
          <SourceSection
            cliScript={cliScript}
            pythonScript={pythonScript}
            rubyScript={rubyScript}
            goScript={goScript}
            installScript={installScript}
            uninstallScript={uninstallScript}
            shimScript={shimScript}
            uninstallShimScript={uninstallShimScript}
          />
          <TesterSection flags={flags} />
          <TroubleshootingSection />
        </motion.main>

        <footer className="border-t border-slate-200 bg-white">
          <div className="mx-auto flex max-w-[1200px] flex-col items-start justify-between gap-2 px-4 py-6 text-xs text-slate-500 sm:flex-row sm:items-center sm:px-6">
            <span>
              fik v{FIK_VERSION} ·{' '}
              <a
                href={FIK_REPO_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="underline underline-offset-2 hover:text-slate-800"
              >
                github.com/Andijabir/Fik
              </a>
            </span>
            <span>
              Stop with <code className="font-mono text-slate-700">fik stop</code> · Uninstall with{' '}
              <code className="font-mono text-slate-700">uninstall fik</code>
            </span>
          </div>
        </footer>
      </div>
    </MotionConfig>
  );
}
