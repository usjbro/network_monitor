import { describe, expect, it } from 'vitest';
import { ClosedTombstones, MAX_CLOSED_TOMBSTONES } from '../closed-tombstones';

// KAN-314: a close can arrive before an older tick that still lists the
// flow. Only the tick in progress at the close, and the first tick to begin
// after it, can be that old; every later tick was built after the close.
describe('ClosedTombstones', () => {
  it('blocks a closed id for the tick in progress and the next one to begin', () => {
    const tombstones = new ClosedTombstones();
    tombstones.close('X');
    expect(tombstones.blocks('X')).toBe(true);
    tombstones.tickBegun();
    expect(tombstones.blocks('X')).toBe(true);
    tombstones.tickBegun();
    expect(tombstones.blocks('X')).toBe(false);
  });

  it('never blocks an id that was not closed', () => {
    expect(new ClosedTombstones().blocks('X')).toBe(false);
  });

  it('restarts the count when the same id closes again', () => {
    const tombstones = new ClosedTombstones();
    tombstones.close('X');
    tombstones.tickBegun();
    tombstones.close('X');
    tombstones.tickBegun();
    expect(tombstones.blocks('X')).toBe(true);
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
