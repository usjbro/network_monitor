// KAN-314: the agent frames each tick's state events between tick_begin and
// tick_end and writes stream events at once, even in the middle of a tick.
// A client applies a tick only when it is complete; stream events never wait.
import { describe, expect, it } from 'vitest';
import { TickAssembler } from '../tick-assembler';

const begin = (tick: number, interfaceEpoch = 0) => ({ type: 'tick_begin', tick, interfaceEpoch, agentTimeMs: 1000 + tick });
const end = (tick: number) => ({ type: 'tick_end', tick });
const part = (tick: number, n: number, parts: number) => ({ type: 'connections_snapshot', tick, part: n, parts, connections: [] });
const stats = { type: 'capture_stats', stats: {} };
const closed = { type: 'connection_closed', id: 'X' };
const switched = { type: 'interface_changed', interface: { name: 'en1', ipAddress: '10.0.0.5' }, interfaceEpoch: 1 };

describe('TickAssembler', () => {
  it('returns a whole tick once, at its tick_end, with its events in order', () => {
    const assembler = new TickAssembler();
    expect(assembler.push(begin(4, 2))).toEqual({});
    expect(assembler.push(part(4, 1, 2))).toEqual({});
    expect(assembler.push(part(4, 2, 2))).toEqual({});
    expect(assembler.push(stats)).toEqual({});
    expect(assembler.push(end(4))).toEqual({
      tick: { tick: 4, interfaceEpoch: 2, agentTimeMs: 1004, events: [part(4, 1, 2), part(4, 2, 2), stats] },
    });
    expect(assembler.push(end(4))).toEqual({});
  });

  it('passes stream events straight through, even inside a tick, and keeps them out of it', () => {
    const assembler = new TickAssembler();
    assembler.push(begin(1));
    expect(assembler.push(switched)).toEqual({ stream: switched });
    assembler.push(stats);
    expect(assembler.push(closed)).toEqual({ stream: closed });
    expect(assembler.push(end(1)).tick?.events).toEqual([stats]);
    expect(assembler.push(closed)).toEqual({ stream: closed });
  });

  it('never returns a tick whose tick_end did not arrive before the next tick_begin', () => {
    const assembler = new TickAssembler();
    assembler.push(begin(1));
    assembler.push(part(1, 1, 2));
    // The stream event inside the abandoned tick still came back at once.
    expect(assembler.push(closed)).toEqual({ stream: closed });
    assembler.push(begin(2));
    expect(assembler.push(end(1))).toEqual({});
    assembler.push(part(2, 1, 1));
    expect(assembler.push(end(2)).tick?.events).toEqual([part(2, 1, 1)]);
  });

  it('ignores a tick_end for another tick, and state events outside a tick', () => {
    const assembler = new TickAssembler();
    expect(assembler.push(stats)).toEqual({});
    assembler.push(begin(3));
    expect(assembler.push(end(2))).toEqual({});
    assembler.push(stats);
    expect(assembler.push(end(3)).tick?.events).toEqual([stats]);
  });

  it('reset drops a tick in progress', () => {
    const assembler = new TickAssembler();
    assembler.push(begin(1));
    assembler.push(stats);
    assembler.reset();
    expect(assembler.push(end(1))).toEqual({});
  });
});
