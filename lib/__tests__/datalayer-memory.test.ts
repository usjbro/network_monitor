// @vitest-environment jsdom
// KAN-422 stage 1: memory stays bounded. One data layer takes 1,000,000
// events (packets, decrypted payloads, findings, and a complete tick every
// 1,000 events) with 20 subscribers; the held buffers never pass their caps
// and the heap after the run is close to the heap early in it. The
// packet and decrypted buffers run at the 10,000 ceiling.
import v8 from 'node:v8';
import vm from 'node:vm';
import { afterEach, expect, it, vi } from 'vitest';
import { setEventStreamFactoryForTests } from '@/lib/sse-reader';
import { DataLayer, type SliceKey } from '@/lib/datalayer/store';
import { TCP } from './helpers/page-harness';

v8.setFlagsFromString('--expose-gc');
const gc = vm.runInNewContext('gc') as () => void;
const heapAfterGc = () => {
  gc();
  gc();
  return process.memoryUsage().heapUsed;
};

const EVENTS = 1_000_000;
const MB = 1024 * 1024;

afterEach(() => setEventStreamFactoryForTests(null));

const none = { rxBytes: 0, txBytes: 0, rxPackets: 0, txPackets: 0 };
const bounds = { cap: 50_000, topN: 200, tracked: 50, evictions: 0, unkeyed: 0, sinceMs: 0, horizonMs: null, totals: none, evicted: none };
const traffic = {
  historyComplete: true, rxBytesTotal: 100, txBytesTotal: 50, rxPacketsTotal: 2, txPacketsTotal: 1,
  rxSpeed: 10, txSpeed: 5, flowCount: 1, firstSeenMs: 0, lastSeenMs: 1000, processName: 'Safari', pid: 1234,
};

it('1,000,000 events with 20 subscribers keep every buffer capped and the heap flat', () => {
  // The stream installs its own rAF for IO renders; run them at once.
  vi.spyOn(window, 'requestAnimationFrame').mockImplementation((cb) => { cb(0); return 0; });
  let onMessage: (raw: string) => void = () => {};
  setEventStreamFactoryForTests((_url, handlers) => {
    onMessage = handlers.onMessage;
    return { close() {} };
  });
  const layer = new DataLayer();
  layer.start();
  // At the ceiling, so the bound under test is the largest a user can set.
  layer.setBufferLimit('packets', 10_000);
  layer.setBufferLimit('decrypted', 10_000);
  const keys: SliceKey[] = ['packets', 'decryptedSegments', 'findings', 'connections', 'endpoints', 'conversations', 'io', 'ioStatus', 'stats', 'captureStats'];
  let notified = 0;
  for (let i = 0; i < 20; i++) {
    const key = keys[i % keys.length];
    layer.retain(key);
    layer.slice(key).subscribe(() => { notified++; });
  }

  const connections = Array.from({ length: 200 }, (_, i) => ({ ...TCP, id: `Tcp-10.0.0.1:${1000 + i}-93.184.216.34:443`, localPort: 1000 + i }));
  const hosts = Array.from({ length: 50 }, (_, i) => `93.184.216.${i}`);
  const rollups = [
    JSON.stringify({ type: 'endpoint_rollup', endpoints: hosts.map((host) => ({ host, ...traffic })), bounds }),
    JSON.stringify({ type: 'conversation_rollup', conversations: hosts.map((remoteAddr) => ({ localAddr: '10.0.0.1', remoteAddr, durationMs: 1000, ...traffic })), bounds }),
  ];
  onMessage(JSON.stringify({ type: 'io_series_status', revision: 1, epoch: 'aaaabbbb', replayWaiting: false, series: [{ id: 'all', filter: '', ok: true }] }));

  let tick = 0;
  let early = 0;
  const t0 = 1_800_000_000_000;
  for (let n = 1; n <= EVENTS; n++) {
    const kind = n % 3;
    if (kind === 0) {
      onMessage(JSON.stringify({ type: 'packet', packet: { id: `pkt-${n}`, timestamp: '12:00:00.000', relativeTimeMs: n, layer: 4, protocol: 'TCP', src: '10.0.0.1', dst: '10.0.0.2', length: 64, summary: `frame ${n}`, hexDump: '00 01 02 03', headerHexDump: 'aa bb', fields: [] } }));
    } else if (kind === 1) {
      onMessage(JSON.stringify({ type: 'decrypted_payload', payload: { connectionId: TCP.id, direction: 'server_to_client', streamId: 1, redacted: false, dataBase64: 'aGVsbG8=' } }));
    } else {
      onMessage(JSON.stringify({ type: 'finding', finding: { id: `finding-${n}`, timestamp: String(n), severity: 'warning', code: 'retransmission', summary: 'retransmitted segment', frameId: `pkt-${n}`, flowId: TCP.id } }));
    }
    if (n % 1000 === 0) {
      tick++;
      onMessage(JSON.stringify({ type: 'tick_begin', tick, interfaceEpoch: 0, agentTimeMs: 0 }));
      onMessage(JSON.stringify({ type: 'connections_snapshot', tick, part: 1, parts: 1, connections }));
      onMessage(rollups[0]);
      onMessage(rollups[1]);
      onMessage(JSON.stringify({ type: 'tick_end', tick }));
      const at = t0 + tick * 1000;
      onMessage(JSON.stringify({
        type: 'io_buckets', revision: 1, epoch: 'aaaabbbb', bucketMs: 100, coveredFromMs: at, coveredToMs: at + 1000, notObserved: [],
        loss: { kernelDropped: 0, ifDropped: 0, unparseable: 0, evaluationSkipped: 0 },
        series: [{ id: 'all', late: 0, lateBuckets: [], buckets: [[at, 3, 300]] }],
      }));
    }
    if (n % 100_000 === 0) {
      const limits = layer.slice('bufferLimits').get();
      expect(layer.slice('packets').get().length).toBeLessThanOrEqual(limits.packets);
      expect(layer.slice('decryptedSegments').get().length).toBeLessThanOrEqual(limits.decrypted);
      expect(layer.slice('findings').get().length).toBeLessThanOrEqual(limits.packets);
      expect(layer.slice('connections').get().length).toBeLessThanOrEqual(200);
      if (n === 100_000) early = heapAfterGc();
    }
  }
  const late = heapAfterGc();
  console.log(`datalayer memory: heapUsed after gc at 100,000 events ${(early / MB).toFixed(1)} MB; after 1,000,000 events ${(late / MB).toFixed(1)} MB; ${notified} notifications`);
  expect(layer.slice('connections').get()).toHaveLength(200);
  expect(layer.slice('packets').get()).toHaveLength(10_000);
  expect(layer.slice('decryptedSegments').get()).toHaveLength(10_000);
  expect(layer.slice('endpoints').get().status).toBe('ready');
  // 5 MB over 900,000 events: under 6 bytes an event, so a leak of even one
  // small number per event fails (checked: 9.8 MB growth).
  expect(late - early).toBeLessThan(5 * MB);
  layer.stop();
}, 120_000);
