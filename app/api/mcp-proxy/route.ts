import { NextRequest, NextResponse } from 'next/server';
import { validateTryCloudflareUrl } from '@/lib/fik-spec';

const MAX_PAYLOAD_BYTES = 32 * 1024;

export async function POST(req: NextRequest) {
  let body: { url?: unknown; apiKey?: unknown; payload?: unknown };
  try {
    const text = await req.text();
    if (Buffer.byteLength(text, 'utf8') > MAX_PAYLOAD_BYTES) {
      return NextResponse.json({ error: 'Request payload is too large.' }, { status: 413 });
    }
    const parsed = JSON.parse(text);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return NextResponse.json({ error: 'JSON body must be an object.' }, { status: 400 });
    }
    body = parsed;
  } catch {
    return NextResponse.json({ error: 'Invalid JSON request body.' }, { status: 400 });
  }

  if (typeof body.url !== 'string' || !body.url.trim()) {
    return NextResponse.json({ error: 'Provide your live https://*.trycloudflare.com/mcp URL.' }, { status: 400 });
  }

  const check = validateTryCloudflareUrl(body.url);
  if (!check.ok) {
    return NextResponse.json({ error: check.error }, { status: 400 });
  }

  if (!check.url.pathname || check.url.pathname === '/') {
    check.url.pathname = '/mcp';
  }

  if (typeof body.apiKey !== 'string' || !body.apiKey.trim()) {
    return NextResponse.json({ error: 'Provide the Bearer API key printed by start fik.' }, { status: 400 });
  }

  if (!body.payload || typeof body.payload !== 'object' || (body.payload as { jsonrpc?: string }).jsonrpc !== '2.0') {
    return NextResponse.json({ error: 'Payload must be a valid JSON-RPC 2.0 object.' }, { status: 400 });
  }

  try {
    const upstream = await fetch(check.url.toString(), {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${body.apiKey.trim()}`,
      },
      body: JSON.stringify(body.payload),
      redirect: 'error',
      signal: AbortSignal.timeout(8000),
    });

    const responseText = await upstream.text();
    let parsed: unknown = responseText;
    try {
      parsed = JSON.parse(responseText);
    } catch {
      // Return raw text if upstream returned non-JSON
    }

    return NextResponse.json(
      {
        status: upstream.status,
        ok: upstream.ok,
        response: parsed,
      },
      { status: 200 }
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unable to reach tunnel URL.';
    return NextResponse.json(
      {
        error: `Tunnel request failed: ${message}. If the temporary link expired, run "start fik" again.`,
      },
      { status: 502 }
    );
  }
}
