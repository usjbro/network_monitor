// @vitest-environment jsdom
//
// Regression coverage for issue #46: app/page.tsx's SSE handler passed the
// raw traceroute_hop event straight to mapTracerouteHopEvent instead of
// unwrapping its nested `hop` field (capture-agent/src/wire.rs's
// `TracerouteHop { hop: Box<TracerouteHopJson> }`), so every hop event
// threw inside the handler's try/catch and was silently dropped. This test
// exercises app/page.tsx's actual onmessage handler against a realistic
// nested wire event, closing the gap the issue itself flagged: the unit
// test for mapTracerouteHopEvent alone can't catch an unwrap bug at the
// call site.
import { describe, expect, it, vi } from 'vitest';
import '@testing-library/jest-dom/vitest';
import { render } from '@testing-library/react';
import TerminalApp from '@/app/page';
import { FakeEventSource, setupPageEventSource } from './helpers/page-harness';

describe('TerminalApp traceroute_hop stream handling', () => {
  setupPageEventSource();

  it('does not throw/log an error when fed a realistic nested traceroute_hop wire event', () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    render(<TerminalApp />);
    const source = FakeEventSource.instances[0];
    expect(source).toBeDefined();
    expect(source.onmessage).not.toBeNull();

    source.onmessage!({
      data: JSON.stringify({
        type: 'traceroute_hop',
        hop: { targetIp: '93.184.216.34', hopNumber: 4, hopIp: '12.122.1.1', rttMs: 18.4 },
      }),
    } as MessageEvent);

    expect(errorSpy).not.toHaveBeenCalledWith(
      'capture-agent: failed to process stream event',
      expect.anything(),
      expect.anything()
    );
    errorSpy.mockRestore();
  });
});
