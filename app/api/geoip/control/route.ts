import { NextRequest, NextResponse } from 'next/server';
import { getGeoIpClient } from '@/lib/stream-response';
import { rejectIfCrossSite } from '@/lib/same-origin';
import { rejectUnlessRelayCaller } from '@/lib/relay-auth/guard';

export async function POST(request: NextRequest) {
  // KAN-105: caller authentication first, before any body, agent or stream.
  const denied = rejectUnlessRelayCaller(request);
  if (denied) return denied;
  // Cross-site rejection next, before the body is even parsed: a page the
  // operator visits must not drive this route through the operator's own
  // browser (JAM-151). With RELAY_CALLER_AUTH off it is the only check;
  // with it on, a second layer behind the caller guard above.
  const crossSite = rejectIfCrossSite(request);
  if (crossSite) return crossSite;

  const body = await request.json();
  if (!['enable', 'disable', 'clear'].includes(body.action)) {
    return NextResponse.json({ error: 'invalid action' }, { status: 400 });
  }
  const client = getGeoIpClient();
  if (body.action === 'enable') {
    return NextResponse.json({ ok: true, disclosure: client.enable() });
  }
  if (body.action === 'disable') {
    client.disable();
    return NextResponse.json({ ok: true });
  }
  await client.clear();
  return NextResponse.json({ ok: true });
}
