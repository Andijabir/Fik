import { FIK_RAW_BASE } from '@/lib/fik-spec';

const TROUBLESHOOTING_ITEMS = [
  {
    title: 'Installer hangs with no output',
    symptom: 'curl -fsSL ... hangs on cPanel/shared hosts',
    cause: 'Many shared hosts have a broken IPv6 route to GitHub, so default curl waits silently before timing out.',
    fix: `Use IPv4 explicitly with timeouts:\ncurl -4 -fSL --show-error --connect-timeout 10 --max-time 60 ${FIK_RAW_BASE}/install.sh | bash`,
  },
  {
    title: 'Agent returns HTTP 530 (Cloudflare origin down)',
    symptom: 'Both /mcp and /api/v1 return HTTP 530',
    cause: 'The temporary trycloudflare.com tunnel stopped, expired, or the host firewall blocked outbound HTTPS to Cloudflare.',
    fix: `Run diagnostics first:\nfik doctor\ntail -n 30 ~/.fik/tunnel.log\n\nTo open a fresh tunnel and key:\nstart fik`,
  },
  {
    title: 'Terminal closes or disconnects while idle',
    symptom: 'Shared host drops the SSH/cPanel web terminal',
    cause: 'Idle terminals are killed by the host session timeout.',
    fix: `Keep the current terminal awake with silent 60s pings:\nstart fik --keepalive\n\nOr detach into tmux, screen, or nohup (if the host allows):\nstart fik --background`,
  },
  {
    title: 'command not found: start or fik',
    symptom: 'Shell cannot find fik right after installing',
    cause: '~/.local/bin is not yet on your current shell PATH.',
    fix: `export PATH="$HOME/.local/bin:$PATH"\nstart fik`,
  },
  {
    title: 'cloudflared download fails',
    symptom: 'Error downloading cloudflared on start fik',
    cause: 'Outbound downloads to GitHub releases are throttled or blocked, or IPv6 stalled.',
    fix: `Run local-only to test:\nstart fik --no-tunnel\n\nOr download cloudflared manually to ~/.fik/bin/cloudflared and run:\nchmod +x ~/.fik/bin/cloudflared`,
  },
  {
    title: 'Running in Jupyter or Google Colab',
    symptom: 'SyntaxError or start: command not found in notebook cells',
    cause: 'Code cells run Python (not bash), and each ! call starts a fresh shell without reloading your profile. Root installs auto-link into /usr/local/bin; non-root notebooks need the full path or a one-time PATH update.',
    fix: `!curl -4 -fsSL --show-error --connect-timeout 10 --max-time 60 ${FIK_RAW_BASE}/install.sh | bash\n!start fik --background\n\n# Non-root notebooks (run once in Python, or use !~/.local/bin/start fik):\nimport os\nos.environ["PATH"] = os.path.expanduser("~/.local/bin") + ":" + os.environ["PATH"]\n\n# Note: push repo changes to main so install.sh and fik update serve them.`,
  },
  {
    title: 'Browser shows DNS_PROBE_FINISHED_NXDOMAIN',
    symptom: 'Web UI link fails to load right after start fik, even though fik doctor shows HTTP 200',
    cause: 'Each quick tunnel creates a brand-new trycloudflare.com subdomain. Opening it before your ISP/OS resolver catches up triggers negative DNS caching (keeping NXDOMAIN stuck for minutes).',
    fix: `Fastest fix (browser): enable Secure DNS -> Cloudflare (1.1.1.1) in Chrome/Edge settings.\n\nIf already cached on Windows, flush DNS instead of waiting:\nipconfig /flushdns\n\nOn default ISP DNS, wait ~60s before opening the link. Confirm the tunnel is live with:\nfik status\nfik doctor`,
  },
];

export function TroubleshootingSection() {
  return (
    <section
      id="troubleshooting"
      className="mx-auto max-w-[1200px] scroll-mt-20 border-t border-slate-200 px-4 py-12 sm:px-6"
    >
      <div className="mb-6 flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between">
        <div className="space-y-1">
          <h2 className="text-xl font-semibold tracking-tight text-slate-900">
            cPanel &amp; shared host troubleshooting
          </h2>
          <p className="text-sm text-slate-600">
            Common issues on restricted hosting terminals and the exact command to diagnose or fix each one.
          </p>
        </div>
        <span className="font-mono text-xs text-slate-500">
          Start with: <code className="rounded bg-slate-200/70 px-1.5 py-0.5 text-slate-900">fik doctor</code>
        </span>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {TROUBLESHOOTING_ITEMS.map((item) => (
          <div
            key={item.title}
            className="flex flex-col gap-2.5 rounded-lg border border-slate-200 bg-white p-4"
          >
            <div className="space-y-1">
              <h3 className="text-sm font-semibold text-slate-900">{item.title}</h3>
              <p className="text-xs text-slate-500">{item.symptom}</p>
            </div>
            <p className="text-xs leading-relaxed text-slate-600">{item.cause}</p>
            <pre className="mt-auto overflow-x-auto whitespace-pre-wrap break-all rounded-md border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-slate-100">
              <code>{item.fix}</code>
            </pre>
          </div>
        ))}
      </div>
    </section>
  );
}
