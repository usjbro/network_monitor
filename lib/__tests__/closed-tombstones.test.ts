import { describe, expect, it } from 'vitest';
import { ClosedTombstones, MAX_CLOSED_TOMBSTONES } from '../closed-tombstones';

// KAN-314: a close can arrive before an older tick that still lists the
// flow. The tombstone hides it until a complete tick no longer lists it.
describe('ClosedTombstones', () => {
  it('blocks a closed id until a complete tick without it', () => {
    const tombstones = new ClosedTombstones();
    tombstones.close('X');
    expect(tombstones.blocks('X')).toBe(true);
    tombstones.tickComplete(new Set(['X', 'Y']));
    expect(tombstones.blocks('X')).toBe(true);
    tombstones.tickComplete(new Set(['Y']));
    expect(tombstones.blocks('X')).toBe(false);
  });

  it('never blocks an id that was not closed', () => {
    expect(new ClosedTombstones().blocks('X')).toBe(false);
  });

  it(`keeps at most ${MAX_CLOSED_TOMBSTONES}, dropping the oldest`, () => {
    const tombstones = new ClosedTombstones();
    for (let i = 0; i <= MAX_CLOSED_TOMBSTONES; i++) tombstones.close(`c${i}`);
    expect(tombstones.blocks('c0')).toBe(false);
    expect(tombstones.blocks('c1')).toBe(true);
    expect(tombstones.blocks(`c${MAX_CLOSED_TOMBSTONES}`)).toBe(true);
  });

  it('clear forgets every tombstone', () => {
    const tombstones = new ClosedTombstones();
    tombstones.close('X');
    tombstones.clear();
    expect(tombstones.blocks('X')).toBe(false);
  });
});
