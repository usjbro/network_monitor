// KAN-215 phase 2: fieldProvenance on rollup and series events. The
// fixtures are shared with the Rust side (capture-agent/src/wire.rs and
// capture-agent/src/io_series.rs `*_fixture` tests).
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  mapConversationRollupEvent,
  mapEndpointRollupEvent,
  mapIoBucketsEvent,
  mapProtocolHierarchyEvent,
  mapServiceTimeUpdateEvent,
  mapTcpSamplesReply,
} from '../agent-mapping';
import { readFieldProvenance, uncovered } from '../model';
import type { ProtocolNode } from '../types';

const MAP_KEY = 'fieldProvenance';
const DIR = path.join(__dirname, '../../capture-agent/tests/fixtures/provenance');
const load = (name: string): any => JSON.parse(readFileSync(path.join(DIR, `${name}.json`), 'utf8'));

// The Rust structural lists (wire.rs ROLLUP_STRUCTURAL and friends).
const ROLLUP = ['type', 'cap', 'topN'];
const TYPE_ONLY = ['type'];
const IO_BUCKETS = ['type', 'revision', 'epoch', 'bucketMs', 'id'];
const TCP_SAMPLES = ['type', 'requestId', 'connectionId', 'generation', 'firstIndex', 'nextIndex', 'more', 'droppedOlder'];

/** The flag-off event: the fixture without any map. */
function stripped(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(stripped);
  if (v && typeof v === 'object') {
    return Object.fromEntries(
      Object.entries(v as Record<string, unknown>)
        .filter(([k]) => k !== MAP_KEY)
        .map(([k, x]) => [k, stripped(x)]),
    );
  }
  return v;
}

const fp = (raw: { fieldProvenance?: unknown }) => readFieldProvenance(raw.fieldProvenance);

/** True when no object anywhere in `v` has a fieldProvenance key. */
function noMaps(v: unknown): boolean {
  return !JSON.stringify(v).includes(`"${MAP_KEY}"`);
}

describe('phase 2 fixtures are fully labelled', () => {
  it.each([
    ['endpoint_rollup', ROLLUP],
    ['conversation_rollup', ROLLUP],
    ['protocol_hierarchy_update', TYPE_ONLY],
    ['service_time_update', TYPE_ONLY],
    ['io_buckets', IO_BUCKETS],
    ['tcp_samples', TCP_SAMPLES],
  ])('%s', (name, structural) => {
    expect(uncovered(load(name), structural)).toEqual([]);
  });
});

describe('endpoint_rollup and conversation_rollup provenance', () => {
  it('keeps each row\'s and the bounds\' maps', () => {
    const raw = load('endpoint_rollup');
    const update = mapEndpointRollupEvent(raw);
    update.rows.forEach((row, i) => expect(row.fieldProvenance).toEqual(fp(raw.endpoints[i])));
    expect(update.bounds.fieldProvenance).toEqual(fp(raw.bounds));
    expect(update.bounds.totals.fieldProvenance).toEqual(fp(raw.bounds.totals));
    expect(update.bounds.evicted.fieldProvenance).toEqual(fp(raw.bounds.evicted));
    expect(update.rows[1].fieldProvenance?.rxSpeed).toEqual({
      label: 'calculated',
      confidence: 'medium',
      method: 'rate/1',
      from: ['rxBytesTotal'],
      reasons: ['partial_flow'],
    });
    expect(update.bounds.fieldProvenance?.sinceMs).toEqual({ label: 'unknown', confidence: 'unknown' });

    const conv = load('conversation_rollup');
    const convUpdate = mapConversationRollupEvent(conv);
    convUpdate.rows.forEach((row, i) => expect(row.fieldProvenance).toEqual(fp(conv.conversations[i])));
    expect(convUpdate.bounds.fieldProvenance).toEqual(fp(conv.bounds));
  });

  it('adds nothing with the flag off', () => {
    expect(noMaps(mapEndpointRollupEvent(stripped(load('endpoint_rollup'))))).toBe(true);
    expect(noMaps(mapConversationRollupEvent(stripped(load('conversation_rollup'))))).toBe(true);
  });
});

describe('protocol_hierarchy_update provenance', () => {
  it('keeps every node\'s map', () => {
    const raw = load('protocol_hierarchy_update');
    const walk = (node: ProtocolNode, w: { fieldProvenance?: unknown; children: unknown[] }) => {
      expect(node.fieldProvenance).toEqual(fp(w));
      node.children.forEach((c, i) => walk(c, w.children[i] as typeof w));
    };
    const root = mapProtocolHierarchyEvent(raw);
    walk(root, raw.hierarchy);
    const app = root.children[0].children[0].children[0].children[0];
    expect(app.fieldProvenance?.name?.reasons).toEqual(['heuristic']);
  });

  it('adds nothing with the flag off', () => {
    expect(noMaps(mapProtocolHierarchyEvent(stripped(load('protocol_hierarchy_update'))))).toBe(true);
  });
});

describe('service_time_update provenance', () => {
  it('keeps each row\'s map', () => {
    const raw = load('service_time_update');
    mapServiceTimeUpdateEvent(raw).forEach((row, i) => expect(row.fieldProvenance).toEqual(fp(raw.summaries[i])));
  });

  it('adds nothing with the flag off', () => {
    expect(noMaps(mapServiceTimeUpdateEvent(stripped(load('service_time_update'))))).toBe(true);
  });
});

describe('io_buckets provenance', () => {
  it('keeps the line\'s, loss\'s, each gap\'s and each series\' maps', () => {
    const raw = load('io_buckets');
    const b = mapIoBucketsEvent(raw);
    expect(b.fieldProvenance).toEqual(fp(raw));
    expect(b.loss.fieldProvenance).toEqual(fp(raw.loss));
    b.notObserved.forEach((g, i) => expect(g.fieldProvenance).toEqual(fp(raw.notObserved[i])));
    b.series.forEach((s, i) => expect(s.fieldProvenance).toEqual(fp(raw.series[i])));
    expect(b.series[0].fieldProvenance?.buckets?.reasons).toEqual(['capture_drops']);
  });

  it('adds nothing with the flag off', () => {
    expect(noMaps(mapIoBucketsEvent(stripped(load('io_buckets'))))).toBe(true);
  });
});

describe('tcp_samples provenance', () => {
  it('keeps the page\'s, seqBase\'s, samples\' and head\'s maps', () => {
    const raw = load('tcp_samples');
    const page = mapTcpSamplesReply(raw);
    if (!page.found || page.stale) throw new Error('expected a page');
    expect(page.fieldProvenance).toEqual(fp(raw));
    expect(page.fieldProvenance?.windowScale).toEqual({ label: 'unknown', confidence: 'unknown' });
    expect(page.seqBase.fieldProvenance).toEqual(fp(raw.seqBase));
    expect(page.samplesFieldProvenance).toEqual(fp(raw.samples));
    expect(page.head?.fieldProvenance).toEqual(fp(raw.head));
  });

  it('keeps windowScale\'s map when scaling was negotiated', () => {
    const raw = load('tcp_samples');
    const map = { local: 'observed', remote: 'observed' };
    const page = mapTcpSamplesReply({ ...raw, windowScale: { local: 7, remote: 8, fieldProvenance: map } });
    if (!page.found || page.stale) throw new Error('expected a page');
    expect(page.windowScale?.fieldProvenance).toEqual(readFieldProvenance(map));
  });

  it('keeps found and stale on a reply without a page', () => {
    const agent = { label: 'observed', confidence: 'high', source: 'agent' };
    const map = { found: agent, stale: agent };
    const missing = mapTcpSamplesReply({ type: 'tcp_samples', requestId: 'r', connectionId: 'c', found: false, stale: false, fieldProvenance: map });
    expect(missing.fieldProvenance).toEqual(readFieldProvenance(map));
    const stale = mapTcpSamplesReply({ type: 'tcp_samples', requestId: 'r', connectionId: 'c', found: true, stale: true, generation: 'g', fieldProvenance: map });
    expect(stale.fieldProvenance).toEqual(readFieldProvenance(map));
  });

  it('adds nothing with the flag off', () => {
    expect(noMaps(mapTcpSamplesReply(stripped(load('tcp_samples'))))).toBe(true);
  });
});
