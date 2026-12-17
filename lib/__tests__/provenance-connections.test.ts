// KAN-215: fieldProvenance on connections_snapshot rows. The fixture is
// shared with the Rust side (capture-agent/src/wire.rs
// connections_provenance_fixture).
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { mapConnectionsSnapshotEvent } from '../agent-mapping';
import { readFieldProvenance, uncovered } from '../model';

const FIXTURE = path.join(__dirname, '../../capture-agent/tests/fixtures/provenance/connections_snapshot.json');
const STRUCTURAL = ['type', 'tick', 'part', 'parts', 'id'];

describe('connections_snapshot provenance', () => {
  const raw = JSON.parse(readFileSync(FIXTURE, 'utf8'));

  it('labels every field of every row', () => {
    expect(uncovered(raw, STRUCTURAL)).toEqual([]);
  });

  it('keeps each row\'s map through the mapper', () => {
    const snapshot = mapConnectionsSnapshotEvent(raw);
    snapshot.connections.forEach((c, i) => {
      expect(c.fieldProvenance).toEqual(readFieldProvenance(raw.connections[i].fieldProvenance));
    });
    expect(snapshot.connections[1].fieldProvenance?.appLayerProtocol).toEqual({
      label: 'inferred',
      confidence: 'low',
      source: 'capture',
      method: 'port_map/1',
      reasons: ['heuristic'],
    });
    expect(snapshot.connections[0].fieldProvenance?.rxBytesTotal).toEqual({
      label: 'observed',
      confidence: 'high',
      source: 'capture',
    });
  });

  it('adds nothing when the agent sends no map (flag off)', () => {
    const row = { ...raw.connections[0] };
    delete row.fieldProvenance;
    const snapshot = mapConnectionsSnapshotEvent({ ...raw, connections: [row] });
    expect('fieldProvenance' in snapshot.connections[0]).toBe(false);
  });
});
