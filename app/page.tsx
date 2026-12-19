import { headers } from 'next/headers';
import { buildFikCliScript, buildInstallScript, buildStartShimScript } from '@/lib/cli-script';
import { generatePreviewBundle, sanitizeOrigin } from '@/lib/fik-spec';
import { FikConsole } from '@/components/fik-console';

export const dynamic = 'force-dynamic';

export default async function HomePage() {
  const hdrs = await headers();
  const host = hdrs.get('x-forwarded-host') || hdrs.get('host') || 'localhost:3000';
  const proto = hdrs.get('x-forwarded-proto') || (host.startsWith('localhost') ? 'http' : 'https');
  const rawOrigin = process.env.APP_URL?.trim() || `${proto}://${host}`;
  const origin = sanitizeOrigin(rawOrigin);

  const cliScript = buildFikCliScript();
  const installScript = buildInstallScript(origin);
  const shimScript = buildStartShimScript();
  const initialBundle = generatePreviewBundle(
    { readOnly: false, noShell: false, port: '', home: '' },
    0
  );

  return (
    <FikConsole
      origin={origin}
      cliScript={cliScript}
      installScript={installScript}
      shimScript={shimScript}
      initialBundle={initialBundle}
    />
  );
}
