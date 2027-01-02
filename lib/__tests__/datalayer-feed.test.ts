// @vitest-environment jsdom
// KAN-422 stage 1: the Feed moved out of app/page.tsx keeps KAN-314's
// delivery rules (whole ticks, interface epochs, close tombstones, reset on
// an agent restart, the delivery-loss banner) and the buffer limits, now
// with the 10,000 ceiling.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setEventStreamFactoryForTests } from '@/lib/sse-reader';
import { BUFFER_CEILING, DataLayer } from '@/lib/datalayer/store';
import { TCP } from './helpers/page-harness';

class FakeStream {
  static instances: FakeStream[] = [];
  closed = false;
  constructor(public onMessage: (raw: string) => void) { FakeStream.instances.push(this); }
  close() { this.closed = true; }
}

let layer: DataLayer;
const send = (data: unknown) => FakeStream.instances[0].onMessage(JSON.stringify(data));
let tickNo = 1;
const tick = (epoch: number, ...events: unknown[]) => {
  const t = tickNo++;
  send({ type: 'tick_begin', tick: t, interfaceEpoch: epoch, agentTimeMs: 0 });
  for (const e of events) send(e);
  send({ type: 'tick_end', tick: t });
  return t;
};
const snapshot = (t: number, connections: unknown[], part = 1, parts = 1) => ({ type: 'connections_snapshot', tick: t, part, parts, connections });
const packet = (n: number) => ({
  type: 'packet',
  packet: { id: `pkt-${n}`, timestamp: '12:00:00.000', relativeTimeMs: n, layer: 4, protocol: 'TCP', src: '10.0.0.1', dst: '10.0.0.2', length: 64, summary: `frame ${n}`, hexDump: '00', headerHexDump: 'aa', fields: [] },
});

beforeEach(() => {
  FakeStream.instances = [];
  tickNo = 1;
  setEventStreamFactoryForTests((_url, handlers) => new FakeStream(handlers.onMessage));
  layer = new DataLayer();
  layer.start();
});

afterEach(() => {
  layer.stop();
  setEventStreamFactoryForTests(null);
  vi.useRealTimers();
});

describe('Feed: ticks', () => {
  it('connections change only at tick_end, and a tick missing a snapshot part changes nothing', () => {
    const t = tickNo++;
    send({ type: 'tick_begin', tick: t, interfaceEpoch: 0, agentTimeMs: 0 });
    send(snapshot(t, [TCP]));
    expect(layer.slice('connections').get()).toEqual([]);
    send({ type: 'tick_end', tick: t });
    expect(layer.slice('connections').get().map((c) => c.id)).toEqual([TCP.id]);
    const t2 = tickNo;
    tick(0, snapshot(t2, [], 1, 2)); // part 2 of 2 never came
    expect(layer.slice('connections').get().map((c) => c.id)).toEqual([TCP.id]);
  });

  it('after interface_changed to epoch 2, a tick built at epoch 1 is ignored', () => {
    send({ type: 'interface_changed', interfaceEpoch: 2, interface: 'en1' });
    const t = tickNo;
    tick(1, snapshot(t, [TCP]));
    expect(layer.slice('connections').get()).toEqual([]);
    expect(layer.slice('interfaceLoading').get()).toBe(true);
    const t2 = tickNo;
    tick(2, snapshot(t2, [TCP]));
    expect(layer.slice('connections').get()).toHaveLength(1);
    expect(layer.slice('interfaceLoading').get()).toBe(false);
  });

  it('a closed connection is not re-added by the next snapshot', () => {
    const t = tickNo;
    tick(0, snapshot(t, [TCP]));
    send({ type: 'connection_closed', id: TCP.id });
    expect(layer.slice('connections').get()).toEqual([]);
    const t2 = tickNo;
    tick(0, snapshot(t2, [TCP]));
    expect(layer.slice('connections').get()).toEqual([]);
  });

  it('an agent restart mid-tick drops the partial tick, and the new agent\'s tick 0 applies', () => {
    send({ type: 'tick_begin', tick: 50, interfaceEpoch: 0, agentTimeMs: 0 });
    send(snapshot(50, [TCP]));
    send({ type: 'connection_status', connected: false });
    send({ type: 'tick_end', tick: 50 });
    expect(layer.slice('connections').get()).toEqual([]);
    expect(layer.slice('agentConnected').get()).toBe(false);
    send({ type: 'connection_status', connected: true });
    send({ type: 'tick_begin', tick: 0, interfaceEpoch: 0, agentTimeMs: 0 });
    send(snapshot(0, [TCP]));
    send({ type: 'tick_end', tick: 0 });
    expect(layer.slice('connections').get()).toHaveLength(1);
    expect(layer.slice('agentConnected').get()).toBe(true);
  });
});

describe('Feed: delivery loss', () => {
  it('a rising delivery_status shows the loss and clears 10 s after the last rise', () => {
    vi.useFakeTimers();
    send({ type: 'delivery_status', stateTicksSkipped: 3, streamEventsDropped: 0, sinceMs: 1 });
    expect(layer.slice('deliveryLoss').get()).toMatchObject({ stateTicksSkipped: 3 });
    vi.advanceTimersByTime(10_000);
    expect(layer.slice('deliveryLoss').get()).toBeNull();
  });
});

describe('Feed: buffers', () => {
  it('150 packets leave the newest 100, newest first', () => {
    for (let n = 1; n <= 150; n++) send(packet(n));
    const held = layer.slice('packets').get();
    expect(held).toHaveLength(100);
    expect(held[0].id).toBe('pkt-150');
  });

  it(`buffer packets 50000 clamps to ${BUFFER_CEILING}, and the slice never holds more`, () => {
    expect(BUFFER_CEILING).toBe(10_000);
    expect(layer.setBufferLimit('packets', 50_000)).toEqual({ applied: 10_000, clamped: true });
    for (let n = 1; n <= 12_000; n++) send(packet(n));
    expect(layer.slice('packets').get()).toHaveLength(10_000);
    expect(layer.slice('bufferLimits').get().packets).toBe(10_000);
  });

  it('lowering the packet limit truncates at once; connections stays a display limit', () => {
    for (let n = 1; n <= 50; n++) send(packet(n));
    expect(layer.setBufferLimit('packets', 10)).toEqual({ applied: 10, clamped: false });
    expect(layer.slice('packets').get()).toHaveLength(10);
    const t = tickNo;
    tick(0, snapshot(t, [TCP]));
    layer.setBufferLimit('connections', 1);
    expect(layer.slice('connections').get()).toHaveLength(1);
    expect(layer.slice('bufferLimits').get().connections).toBe(1);
  });
});

describe('Feed: lifecycle and robustness', () => {
  it('start twice opens one stream; stop closes it', () => {
    layer.start();
    expect(FakeStream.instances).toHaveLength(1);
    layer.stop();
    expect(FakeStream.instances[0].closed).toBe(true);
  });

  it('a burst of IO events in one frame bumps the io snapshot once', () => {
    const frames: FrameRequestCallback[] = [];
    vi.spyOn(window, 'requestAnimationFrame').mockImplementation((cb) => { frames.push(cb); return frames.length; });
    const before = layer.slice('io').get();
    send({ type: 'io_series_status', revision: 1, epoch: 'aaaabbbb', replayWaiting: false, series: [{ id: 'dns', filter: 'dns', ok: true }] });
    send({ type: 'io_series_status', revision: 2, epoch: 'aaaabbbb', replayWaiting: false, series: [{ id: 'dns', filter: 'dns', ok: true }] });
    expect(frames).toHaveLength(1);
    expect(layer.slice('io').get()).toBe(before);
    frames[0](0);
    expect(layer.slice('io').get()).not.toBe(before);
    expect(layer.slice('ioStatus').get()).toMatchObject({ revision: 2 });
  });

  it('after the io slice is reset, IO events land in its new history', () => {
    const frames: FrameRequestCallback[] = [];
    vi.spyOn(window, 'requestAnimationFrame').mockImplementation((cb) => { frames.push(cb); return frames.length; });
    layer.slice('io').reset();
    const fresh = layer.slice('io').get().history;
    send({ type: 'io_series_status', revision: 1, epoch: 'aaaabbbb', replayWaiting: false, series: [{ id: 'dns', filter: 'dns', ok: true }] });
    frames[0](0);
    expect(layer.slice('io').get().history).toBe(fresh);
    expect(fresh.version).toBeGreaterThan(0);
  });

  it('a malformed event is logged and skipped; later events still apply', () => {
    const error = vi.spyOn(console, 'error').mockImplementation(() => {});
    FakeStream.instances[0].onMessage('{not json');
    send(packet(1));
    expect(error).toHaveBeenCalled();
    expect(layer.slice('packets').get()).toHaveLength(1);
  });

  it('side-channel listeners see interface_changed after the slices are updated', () => {
    const seen: boolean[] = [];
    layer.on('interface_changed', () => seen.push(layer.slice('interfaceLoading').get()));
    send({ type: 'interface_changed', interfaceEpoch: 1, interface: 'en1' });
    expect(seen).toEqual([true]);
  });
});

describe('Feed: finalized capture files (KAN-327)', () => {
  const finalized = (segment: number, extra: Record<string, unknown> = {}) => ({
    type: 'capture_file_finalized',
    path: `/Users/me/captures/run1-${segment}.pcapng`,
    runId: '0b0c8a52-6f4e-4d2a-9c11-3f2a6b7e8d90',
    segment,
    bytes: 100,
    sha256: 'ab'.repeat(32),
    packets: 1,
    backpressureDrops: 0,
    reason: 'rotated',
    ...extra,
  });

  it('keeps them newest first, one per recording, and skips a malformed one', () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
    send(finalized(1));
    send(finalized(2));
    send(finalized(1, { bytes: 200 }));
    send(finalized(3, { sha256: 'nope' }));
    expect(layer.slice('finalizedFiles').get().map((f) => [f.segment, f.bytes])).toEqual([
      [1, 200],
      [2, 100],
    ]);
    spy.mockRestore();
  });

  it('keeps at most 64', () => {
    for (let i = 0; i < 70; i++) send(finalized(i));
    const files = layer.slice('finalizedFiles').get();
    expect(files).toHaveLength(64);
    expect(files[0].segment).toBe(69);
  });
});
