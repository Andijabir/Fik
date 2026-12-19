import { NextResponse } from 'next/server';
import { buildStartShimScript } from '@/lib/cli-script';

export async function GET() {
  return new NextResponse(buildStartShimScript(), {
    status: 200,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
    },
  });
}
