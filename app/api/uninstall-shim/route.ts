import { NextResponse } from 'next/server';
import { buildUninstallShimScript } from '@/lib/cli-script';

export async function GET() {
  return new NextResponse(buildUninstallShimScript(), {
    status: 200,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
    },
  });
}
