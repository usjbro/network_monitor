// KAN-314: what one SSE tab holds and sends, the relay's half of the agent's
// two delivery classes (docs/wire-protocol.md "Delivery"). A tab holds at
// most the newest complete tick not yet started, the tick it is sending, and
// MAX_TAB_STREAM_EVENTS stream events, so a tab that stops reading costs the
// relay a bounded amount. Ticks are shared by reference with other tabs.
//
// Its losses are its own: every held tick a newer one replaces is skipped,
// every stream event over the cap is dropped (oldest first), and its
// delivery_status adds the agent's losses since the tab opened.
import { CompleteTick } from './tick-assembler';

export const MAX_TAB_STREAM_EVENTS = 1024;
// At most this many stream events go out between two events of a tick, so a
// constant stream can't hold a tick back (the agent's own writer does the same).
export const MAX_STREAM_EVENTS_BETWEEN_TICK_EVENTS = 64;

export interface DeliveryCounts {
  stateTicksSkipped: number;
  streamEventsDropped: number;
}

export interface DeliveryStatusEvent extends DeliveryCounts {
  type: 'delivery_status';
  sinceMs: number;
}

const ZERO: DeliveryCounts = { stateTicksSkipped: 0, streamEventsDropped: 0 };
const plus = (a: DeliveryCounts, b: DeliveryCounts): DeliveryCounts => ({
  stateTicksSkipped: a.stateTicksSkipped + b.stateTicksSkipped,
  streamEventsDropped: a.streamEventsDropped + b.streamEventsDropped,
});
const minus = (a: DeliveryCounts, b: DeliveryCounts): DeliveryCounts => ({
  stateTicksSkipped: Math.max(0, a.stateTicksSkipped - b.stateTicksSkipped),
  streamEventsDropped: Math.max(0, a.streamEventsDropped - b.streamEventsDropped),
});

// A connection_status is never dropped: a tab that missed a disconnect would
// keep the old agent's interface epoch and tick state. There are few of them.
const isStatus = (event: unknown) => (event as { type?: unknown } | null)?.type === 'connection_status';

export class TabDelivery {
  private readonly sinceMs: number;
  private stream: unknown[] = [];
  private head = 0;
  private held: CompleteTick | null = null;
  private sending: { events: unknown[]; next: number } | null = null;
  private streamSinceTickEvent = 0;
  private own: DeliveryCounts = { ...ZERO };
  // The agent's counts are per agent connection: `agentBase` is where this
  // tab started counting on the current one, `agentOffset` what earlier
  // connections added, so the tab's totals never go down.
  private agentBase: DeliveryCounts;
  private agentLast: DeliveryCounts;
  private agentOffset: DeliveryCounts = { ...ZERO };
  private sent: DeliveryCounts = { ...ZERO };

  constructor(
    private readonly send: (event: unknown) => void,
    { agentBaseline = ZERO, now = Date.now }: { agentBaseline?: DeliveryCounts; now?: () => number } = {},
  ) {
    this.sinceMs = now();
    this.agentBase = { ...agentBaseline };
    this.agentLast = { ...agentBaseline };
  }

  /** A complete tick. Replaces, and counts as skipped, a held one not yet started. */
  offerTick(tick: CompleteTick): void {
    if (this.held) this.own.stateTicksSkipped++;
    this.held = tick;
  }

  /** A stream event. Over the cap, the oldest one that isn't a connection_status is dropped. */
  offerStream(event: unknown): void {
    this.stream.push(event);
    if (this.stream.length - this.head <= MAX_TAB_STREAM_EVENTS) return;
    let oldest = this.head;
    while (oldest < this.stream.length && isStatus(this.stream[oldest])) oldest++;
    if (oldest === this.head) this.head++;
    else this.stream.splice(oldest, 1);
    this.own.streamEventsDropped++;
    if (this.head > MAX_TAB_STREAM_EVENTS) {
      this.stream = this.stream.slice(this.head);
      this.head = 0;
    }
  }

  /** The agent's delivery_status for the relay's connection: cumulative counts on that connection. */
  agentStatus(counts: DeliveryCounts): void {
    this.agentLast = { stateTicksSkipped: counts.stateTicksSkipped, streamEventsDropped: counts.streamEventsDropped };
  }

  /**
   * The relay lost the agent. A held tick is from the old connection and is
   * dropped, not counted; a tick being sent is finished. The new connection's
   * counts start at 0.
   */
  agentDisconnected(): void {
    this.held = null;
    this.agentOffset = plus(this.agentOffset, minus(this.agentLast, this.agentBase));
    this.agentBase = { ...ZERO };
    this.agentLast = { ...ZERO };
  }

  status(): DeliveryStatusEvent {
    const total = plus(this.own, plus(this.agentOffset, minus(this.agentLast, this.agentBase)));
    return { type: 'delivery_status', ...total, sinceMs: this.sinceMs };
  }

  /** Sends up to `room` events: the status if it changed, then stream events and tick events. */
  pump(room: number): void {
    while (room > 0) {
      const status = this.status();
      if (status.stateTicksSkipped !== this.sent.stateTicksSkipped || status.streamEventsDropped !== this.sent.streamEventsDropped) {
        this.sent = { stateTicksSkipped: status.stateTicksSkipped, streamEventsDropped: status.streamEventsDropped };
        this.send(status);
        room--;
        continue;
      }
      const hasStream = this.head < this.stream.length;
      const hasTick = this.sending !== null || this.held !== null;
      // A connection_status waits only for a tick already being sent: the
      // page resets its tick state on a disconnect, and that tick came first.
      const streamFirst = hasStream && (!hasTick || (isStatus(this.stream[this.head])
        ? this.sending === null
        : this.streamSinceTickEvent < MAX_STREAM_EVENTS_BETWEEN_TICK_EVENTS));
      if (!streamFirst && !this.sending && this.held) {
        const { tick, interfaceEpoch, agentTimeMs, events } = this.held;
        this.held = null;
        this.sending = { events: [{ type: 'tick_begin', tick, interfaceEpoch, agentTimeMs }, ...events, { type: 'tick_end', tick }], next: 0 };
      }
      if (streamFirst) {
        const event = this.stream[this.head];
        this.stream[this.head++] = undefined;
        if (this.head === this.stream.length) {
          this.stream = [];
          this.head = 0;
        }
        this.streamSinceTickEvent++;
        this.send(event);
      } else if (this.sending) {
        this.send(this.sending.events[this.sending.next++]);
        this.streamSinceTickEvent = 0;
        if (this.sending.next === this.sending.events.length) this.sending = null;
      } else {
        return;
      }
      room--;
    }
  }
}
