import fs from 'node:fs';
import path from 'node:path';
import {
  buildFikCliScript,
  buildInstallScript,
  buildStartShimScript,
  buildUninstallScript,
  buildUninstallShimScript,
} from '@/lib/cli-script';
import { FIK_RAW_BASE, generatePreviewBundle } from '@/lib/fik-spec';
import { FikConsole } from '@/components/fik-console';

export const dynamic = 'force-dynamic';

function readRepoFile(relPath: string): string {
  try {
    return fs.readFileSync(path.join(process.cwd(), relPath), 'utf8');
  } catch {
    return '';
  }
}

export default async function HomePage() {
  const cliScript = buildFikCliScript();
  const pythonScript = readRepoFile('fik.py');
  const rubyScript = readRepoFile('fik.rb');
  const goScript = readRepoFile('cmd/fik/main.go');
  const installScript = buildInstallScript(FIK_RAW_BASE);
  const uninstallScript = buildUninstallScript();
  const shimScript = buildStartShimScript();
  const uninstallShimScript = buildUninstallShimScript();
  const initialBundle = generatePreviewBundle(
    { readOnly: false, noShell: false, port: '', home: '' },
    0
  );

  return (
    <FikConsole
      cliScript={cliScript}
      pythonScript={pythonScript}
      rubyScript={rubyScript}
      goScript={goScript}
      installScript={installScript}
      uninstallScript={uninstallScript}
      shimScript={shimScript}
      uninstallShimScript={uninstallShimScript}
      initialBundle={initialBundle}
    />
  );
}
