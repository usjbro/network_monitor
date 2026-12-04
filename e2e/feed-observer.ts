// KAN-105 Task 4: the page reads its live feed with fetch() (lib/sse-reader),
// not EventSource, so CDP's Network.eventSourceMessageReceived no longer
// fires. This wraps the page's fetch before any page script runs, tees the
// /api/stream body, and records each SSE event's data, which the test reads
// back with the returned function.
import type { Page } from '@playwright/test';

declare global {
  interface Window {
    __feedEvents?: string[];
  }
}

export async function observeFeed(page: Page): Promise<() => Promise<string[]>> {
  await page.addInitScript(() => {
    window.__feedEvents = [];
    const original = window.fetch.bind(window);
    window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
      const response = await original(input, init);
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (new URL(url, location.href).pathname !== '/api/stream' || !response.body) return response;
      const [mine, theirs] = response.body.tee();
      void (async () => {
        const reader = mine.getReader();
        const decoder = new TextDecoder();
        let pending = '';
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          pending += decoder.decode(value, { stream: true });
          let end: number;
          while ((end = pending.indexOf('\n\n')) !== -1) {
            const frame = pending.slice(0, end);
            pending = pending.slice(end + 2);
            const data = frame
              .split('\n')
              .filter((line) => line.startsWith('data:'))
              .map((line) => line.slice(5).replace(/^ /, ''))
              .join('\n');
            if (data) window.__feedEvents!.push(data);
          }
        }
      })().catch(() => {});
      return new Response(theirs, { status: response.status, statusText: response.statusText, headers: response.headers });
    };
  });
  return () => page.evaluate(() => (window.__feedEvents ?? []).slice());
}
