import { buildStreamResponse } from '@/lib/stream-response';
import { rejectUnlessRelayCaller } from '@/lib/relay-auth/guard';

export async function GET(request: Request) {
  // KAN-105: caller authentication first, before any body, agent or stream.
  const denied = rejectUnlessRelayCaller(request);
  if (denied) return denied;
  return buildStreamResponse({ request });
}
