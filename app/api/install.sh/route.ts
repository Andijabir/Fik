import { NextRequest, NextResponse } from 'next/server';
import { buildInstallScript } from '@/lib/cli-script';

export async function GET(req: NextRequest) {
  const forwardedProto = req.headers.get('x-forwarded-proto');
  const forwardedHost = req.headers.get('x-forwarded-host');
  const host = forwardedHost || req.headers.get('host') || req.nextUrl.host;
  const proto = forwardedProto === 'http' || forwardedProto === 'https' ? forwardedProto : req.nextUrl.protocol.replace(':', '');
  const origin = process.env.APP_URL?.trim() || `${proto}://${host}`;

  return new NextResponse(buildInstallScript(origin), {
    status: 200,
    headers: {
      'Content-Type': 'text/x-shellscript; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
    },
  });
}
