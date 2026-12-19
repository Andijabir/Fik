import { NextRequest, NextResponse } from 'next/server';
import { buildFikCliScript } from '@/lib/cli-script';

export async function GET(req: NextRequest) {
  const script = buildFikCliScript();
  const isDownload = req.nextUrl.searchParams.get('download') === '1';

  const headers: Record<string, string> = {
    'Content-Type': 'text/javascript; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  };

  if (isDownload) {
    headers['Content-Disposition'] = 'attachment; filename="fik.mjs"';
  }

  return new NextResponse(script, { status: 200, headers });
}
