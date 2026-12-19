import { NextResponse } from 'next/server';
import { buildUninstallScript } from '@/lib/cli-script';

export async function GET() {
  return new NextResponse(buildUninstallScript(), {
    status: 200,
    headers: {
      'Content-Type': 'text/x-shellscript; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
    },
  });
}
