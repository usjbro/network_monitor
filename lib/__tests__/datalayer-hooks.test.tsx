// @vitest-environment jsdom
// KAN-422 stage 1: useSlice re-renders only the readers of the slice that changed.
import { describe, expect, it } from 'vitest';
import { act, render } from '@testing-library/react';
import { DataLayer } from '@/lib/datalayer/store';
import { DataLayerContext, useDataLayer, useSlice } from '@/lib/datalayer/hooks';

describe('useSlice', () => {
  it('re-renders readers of the changed slice only', () => {
    const layer = new DataLayer();
    const renders = { a: 0, b: 0, status: 0 };
    function PacketsA() { renders.a++; return <p>{useSlice('packets').length}</p>; }
    function PacketsB() { renders.b++; return <p>{useSlice('packets').length}</p>; }
    function Status() { renders.status++; return <p>{String(useSlice('agentConnected'))}</p>; }
    render(
      <DataLayerContext.Provider value={layer}>
        <PacketsA />
        <PacketsB />
        <Status />
      </DataLayerContext.Provider>,
    );
    const before = { ...renders };
    act(() => { layer.slice('packets').set([{ id: 'p' } as never]); });
    expect(renders.a).toBe(before.a + 1);
    expect(renders.b).toBe(before.b + 1);
    expect(renders.status).toBe(before.status);
  });

  it('useDataLayer outside a provider throws', () => {
    function Bare() { useDataLayer(); return null; }
    expect(() => render(<Bare />)).toThrow(/DataLayerProvider/);
  });
});
