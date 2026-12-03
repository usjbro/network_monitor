// KAN-105: shared helpers for the /api/session routes.

export const EXCHANGE_MAX_BODY_BYTES = 256;

/** JSON that no cache keeps: these bodies carry codes and tokens. */
export function sessionJson(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  });
}

/**
 * The body as UTF-8 text, or null once it exceeds `max` bytes. Counts the
 * streamed bytes, not Content-Length, and stops reading at the limit.
 */
export async function readBoundedBody(request: Request, max: number): Promise<string | null> {
  if (Number(request.headers.get('content-length')) > max) return null;
  if (!request.body) return '';
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    length += value.byteLength;
    if (length > max) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}
