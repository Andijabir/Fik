import { NextResponse } from 'next/server';
import { buildInstallScript } from '@/lib/cli-script';
import { FIK_RAW_BASE } from '@/lib/fik-spec';

export async function GET() {
  return new NextResponse(buildInstallScript(FIK_RAW_BASE), {
    status: 200,
    headers: {
      'Content-Type': 'text/x-shellscript; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
    },
  });
}
