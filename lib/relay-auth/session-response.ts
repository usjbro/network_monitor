// KAN-105: shared helpers for the /api/session routes.

export const EXCHANGE_MAX_BODY_BYTES = 256;

/** JSON that no cache keeps: these bodies carry codes and tokens. */
export function sessionJson(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  });
}

export type BoundedBody = { ok: true; text: string } | { ok: false; reason: 'too_large' | 'unreadable' };

/**
 * The body as UTF-8 text, refused once it exceeds `max` bytes. Counts the
 * streamed bytes, not Content-Length, and stops reading at the limit. A body
 * stream that fails (the client went away) is `unreadable`, not a throw.
 */
export async function readBoundedBody(request: Request, max: number): Promise<BoundedBody> {
  if (Number(request.headers.get('content-length')) > max) return { ok: false, reason: 'too_large' };
  if (!request.body) return { ok: true, text: '' };
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > max) {
        await reader.cancel().catch(() => {});
        return { ok: false, reason: 'too_large' };
      }
      chunks.push(value);
    }
  } catch {
    await reader.cancel().catch(() => {});
    return { ok: false, reason: 'unreadable' };
  }
  return { ok: true, text: Buffer.concat(chunks).toString('utf8') };
}
