// KAN-314: groups the agent's state events into whole ticks. The agent frames
// each tick's state events between tick_begin and tick_end, and writes stream
// events (packets, findings, closes, control replies) as soon as they happen,
// including in the middle of a tick. A stream event is handed back at once and
// never held with, or discarded with, a tick. A tick comes back only at its own
// tick_end; one cut short by the next tick_begin is dropped whole, so a client
// never applies part of a tick (docs/wire-protocol.md "Delivery").
import { TICK_STATE_EVENT_TYPES, mapTickBeginEvent } from './agent-mapping';

export interface CompleteTick {
  tick: number;
  interfaceEpoch: number;
  agentTimeMs: number;
  events: unknown[];
}

export class TickAssembler {
  private open: CompleteTick | null = null;

  push(event: { type: string }): { stream?: unknown; tick?: CompleteTick } {
    if (event.type === 'tick_begin') {
      // Cleared first: a malformed tick_begin still ends the tick before it.
      this.open = null;
      this.open = { ...mapTickBeginEvent(event), events: [] };
      return {};
    }
    if (event.type === 'tick_end') {
      const open = this.open;
      if (!open || (event as { tick?: unknown }).tick !== open.tick) return {};
      this.open = null;
      return { tick: open };
    }
    if (!TICK_STATE_EVENT_TYPES.has(event.type)) return { stream: event };
    // A state event outside a tick has no tick to belong to.
    this.open?.events.push(event);
    return {};
  }

  /** Whether a tick has begun and not yet ended. */
  get isOpen(): boolean {
    return this.open !== null;
  }

  /** Drops a tick in progress, e.g. when the agent connection drops. */
  reset(): void {
    this.open = null;
  }
}
