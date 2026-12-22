// @vitest-environment jsdom
// KAN-422 stage 1: the provider opens exactly one feed, even under Strict
// Mode's mount, unmount, mount, and closes it on unmount.
import { StrictMode } from 'react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { render } from '@testing-library/react';
import { setEventStreamFactoryForTests } from '@/lib/sse-reader';
import { DataLayerProvider } from '@/lib/datalayer/provider';
import { useSlice } from '@/lib/datalayer/hooks';

class FakeStream {
  static instances: FakeStream[] = [];
  closed = false;
  constructor() { FakeStream.instances.push(this); }
  close() { this.closed = true; }
}

beforeEach(() => {
  FakeStream.instances = [];
  setEventStreamFactoryForTests(() => new FakeStream());
});
afterEach(() => setEventStreamFactoryForTests(null));

function Reader() {
  return <p>{useSlice('packets').length} packets</p>;
}

describe('DataLayerProvider', () => {
  it('under StrictMode leaves exactly one open feed; unmount closes it', () => {
    const { unmount, getByText } = render(
      <StrictMode>
        <DataLayerProvider retainAll>
          <Reader />
        </DataLayerProvider>
      </StrictMode>,
    );
    expect(getByText('0 packets')).toBeTruthy();
    expect(FakeStream.instances.filter((s) => !s.closed)).toHaveLength(1);
    unmount();
    expect(FakeStream.instances.filter((s) => !s.closed)).toHaveLength(0);
  });
});
