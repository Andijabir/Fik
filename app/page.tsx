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

export default async function HomePage() {
  const cliScript = buildFikCliScript();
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
      installScript={installScript}
      uninstallScript={uninstallScript}
      shimScript={shimScript}
      uninstallShimScript={uninstallShimScript}
      initialBundle={initialBundle}
    />
  );
}
