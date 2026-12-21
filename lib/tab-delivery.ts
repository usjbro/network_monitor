// KAN-314: what one SSE tab holds and sends, the relay's half of the agent's
// two delivery classes (docs/wire-protocol.md "Delivery"). A tab holds at
// most the newest complete tick not yet started, the tick it is sending, and
// MAX_TAB_STREAM_EVENTS stream events (plus as many results waiting for their
// tick), so a tab that stops reading costs the relay a bounded amount. Each
// tab assembles its own ticks, but the event objects in them are the ones
// every tab received, held by reference.
//
// Its losses are its own: every held tick a newer one replaces is skipped,
// every stream event over the cap is dropped (oldest first), and its
// delivery_status adds the agent's losses since the tab opened.
import { calculated, entry, type FieldProvenance, serializeFieldProvenance, type WireFieldProvenance } from './model';
import { CompleteTick } from './tick-assembler';

export const MAX_TAB_STREAM_EVENTS = 1024;
// At most this many stream events go out between two events of a tick, so a
// constant stream can't hold a tick back (the agent's own writer does the same).
export const MAX_STREAM_EVENTS_BETWEEN_TICK_EVENTS = 64;
// Like the agent's, a tab's delivery_status goes out at most once a second.
export const DELIVERY_STATUS_INTERVAL_MS = 1_000;

export interface DeliveryCounts {
  stateTicksSkipped: number;
  streamEventsDropped: number;
  /** KAN-414: the agent's dropped security findings, only with its SECURITY_FINDINGS=1. */
  securityFindingsDropped?: number;
}

export interface DeliveryStatusEvent extends DeliveryCounts {
  type: 'delivery_status';
  sinceMs: number;
  /** KAN-215: the relay's labels, only with its PROVENANCE=1. */
  fieldProvenance?: WireFieldProvenance;
}

// KAN-215: a tab's counts add its own losses to the agent's increase, so they
// are calculated; sinceMs is the relay's own clock.
function statusProvenance(security: boolean): WireFieldProvenance {
  const sum = calculated('sum/1', {});
  const map: FieldProvenance = { stateTicksSkipped: sum, streamEventsDropped: sum };
  if (security) map.securityFindingsDropped = sum;
  map.sinceMs = entry('observed', 'relay');
  return serializeFieldProvenance(map);
}

const ZERO: DeliveryCounts = { stateTicksSkipped: 0, streamEventsDropped: 0 };
const sec = (c: DeliveryCounts) => c.securityFindingsDropped ?? 0;
const plus = (a: DeliveryCounts, b: DeliveryCounts): DeliveryCounts => ({
  stateTicksSkipped: a.stateTicksSkipped + b.stateTicksSkipped,
  streamEventsDropped: a.streamEventsDropped + b.streamEventsDropped,
  securityFindingsDropped: sec(a) + sec(b),
});
const minus = (a: DeliveryCounts, b: DeliveryCounts): DeliveryCounts => ({
  stateTicksSkipped: Math.max(0, a.stateTicksSkipped - b.stateTicksSkipped),
  streamEventsDropped: Math.max(0, a.streamEventsDropped - b.streamEventsDropped),
  securityFindingsDropped: Math.max(0, sec(a) - sec(b)),
});
const same = (a: DeliveryCounts, b: DeliveryCounts) =>
  a.stateTicksSkipped === b.stateTicksSkipped && a.streamEventsDropped === b.streamEventsDropped && sec(a) === sec(b);

// A connection_status is never dropped, and no new tick goes out ahead of
// one: a tab that missed a disconnect, or saw the new connection's tick
// first, would mix two agent connections' tick and epoch state. There are few.
const typeOf = (event: unknown) => (event as { type?: unknown } | null)?.type;
const isStatus = (event: unknown) => typeOf(event) === 'connection_status';
// The relay replays these to a tab only when it opens, so a tab that lost
// one would keep a stale capture config or IO series set: only the newest
// of each is kept, and it is never dropped.
const LATEST_ONLY = new Set(['capture_config', 'io_series_status']);
const isKept = (event: unknown) => isStatus(event) || LATEST_ONLY.has(typeOf(event) as string);

// A FIFO whose sent and dropped slots are cleared at once, compacted whenever
// it empties or its consumed prefix reaches the cap.
class Queue {
  private items: unknown[] = [];
  private head = 0;
  statuses = 0;

  get size(): number { return this.items.length - this.head; }
  peek(): unknown { return this.items[this.head]; }

  push(event: unknown): void {
    const type = typeOf(event);
    if (LATEST_ONLY.has(type as string)) {
      const older = this.items.findIndex((e, i) => i >= this.head && typeOf(e) === type);
      if (older >= 0) this.items.splice(older, 1);
    }
    this.items.push(event);
    if (isStatus(event)) this.statuses++;
  }

  shift(): unknown {
    const event = this.items[this.head];
    this.items[this.head++] = undefined;
    if (isStatus(event)) this.statuses--;
    this.compact();
    return event;
  }

  /** Drops the oldest event that may be dropped; false if there is none. */
  dropOldest(): boolean {
    if (!isKept(this.items[this.head])) {
      this.items[this.head++] = undefined;
      this.compact();
      return true;
    }
    for (let i = this.head + 1; i < this.items.length; i++) {
      if (!isKept(this.items[i])) {
        this.items.splice(i, 1);
        return true;
      }
    }
    return false;
  }

  private compact(): void {
    if (this.head === this.items.length) {
      this.items = [];
      this.head = 0;
    } else if (this.head >= MAX_TAB_STREAM_EVENTS) {
      this.items = this.items.slice(this.head);
      this.head = 0;
    }
  }
}

export class TabDelivery {
  private readonly sinceMs: number;
  private readonly now: () => number;
  private readonly provenance: boolean;
  private stream = new Queue();
  private held: CompleteTick | null = null;
  private sending: { events: unknown[]; next: number; id: number } | null = null;
  private streamSinceTickEvent = 0;
  // Ticks are numbered as offered; a waiting result names the tick after
  // which it may go out.
  private offered = 0;
  private heldId = 0;
  private finished = 0;
  private waiting: Array<{ event: unknown; after: number }> = [];
  private own: DeliveryCounts = { ...ZERO };
  // The agent's counts are per agent connection: `agentBase` is where this
  // tab started counting on the current one, `agentOffset` what earlier
  // connections added, so the tab's totals never go down.
  private agentBase: DeliveryCounts;
  private agentLast: DeliveryCounts;
  private agentOffset: DeliveryCounts = { ...ZERO };
  private sent: DeliveryCounts = { ...ZERO };
  // KAN-414: whether the agent reports dropped security findings at all;
  // a tab's status carries the count only then.
  private securitySeen = false;
  private changed = false;
  private statusSentAt = -Infinity;
  // send() can offer and pump again before it returns (writing tick_end can
  // emit a cached enrichment result); the outer pump carries on instead.
  private pumping = false;

  constructor(
    private readonly send: (event: unknown) => void,
    {
      agentBaseline = ZERO,
      now = Date.now,
      provenance = false,
    }: { agentBaseline?: DeliveryCounts; now?: () => number; provenance?: boolean } = {},
  ) {
    this.now = now;
    this.provenance = provenance;
    this.sinceMs = now();
    this.agentBase = { ...agentBaseline };
    this.agentLast = { ...agentBaseline };
    this.securitySeen = agentBaseline.securityFindingsDropped !== undefined;
  }

  /** A complete tick. Replaces, and counts as skipped, a held one not yet started. */
  offerTick(tick: CompleteTick): void {
    if (this.held) this.lost('stateTicksSkipped');
    this.held = tick;
    this.heldId = ++this.offered;
  }

  /** A stream event. Over the cap, the oldest one that isn't a connection_status is dropped. */
  offerStream(event: unknown): void {
    this.stream.push(event);
    if (this.stream.size > MAX_TAB_STREAM_EVENTS && this.stream.dropOldest()) this.lost('streamEventsDropped');
  }

  /**
   * An event about a row that must reach the page after the ticks already
   * held or being assembled (with `tickOpen`): a connection_enrichment, so
   * the page has the row to put it on, and a connection_closed, so no tick
   * built before the close follows it by more than the one the page expects.
   * With neither, it goes out as a stream event.
   */
  offerAfterTick(event: unknown, { tickOpen = false }: { tickOpen?: boolean } = {}): void {
    const after = this.offered + (tickOpen ? 1 : 0);
    if (after <= this.finished || (!tickOpen && !this.held && !this.sending)) {
      this.offerStream(event);
      return;
    }
    this.waiting.push({ event, after });
    if (this.waiting.length > MAX_TAB_STREAM_EVENTS) {
      this.waiting.shift();
      this.lost('streamEventsDropped');
    }
  }

  /** The agent's delivery_status for the relay's connection: cumulative counts on that connection. */
  agentStatus(counts: DeliveryCounts): void {
    this.agentLast = { ...counts };
    if (counts.securityFindingsDropped !== undefined) this.securitySeen = true;
    this.changed = true;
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
    return {
      type: 'delivery_status',
      stateTicksSkipped: total.stateTicksSkipped,
      streamEventsDropped: total.streamEventsDropped,
      ...(this.securitySeen && { securityFindingsDropped: sec(total) }),
      sinceMs: this.sinceMs,
      ...(this.provenance && { fieldProvenance: statusProvenance(this.securitySeen) }),
    };
  }

  /** Sends up to `room` events: the status if due, then stream events and tick events. */
  pump(room: number): void {
    if (this.pumping) return;
    this.pumping = true;
    try {
      this.pumpUpTo(room);
    } finally {
      this.pumping = false;
    }
  }

  private pumpUpTo(room: number): void {
    while (room > 0) {
      if (this.statusDue()) {
        const status = this.status();
        this.sent = { ...status };
        this.send(status);
        room--;
        continue;
      }
      if (this.streamFirst()) {
        this.streamSinceTickEvent++;
        this.send(this.stream.shift());
      } else if (this.sending || this.held) {
        this.sendTickEvent();
      } else {
        return;
      }
      room--;
    }
  }

  private streamFirst(): boolean {
    if (this.stream.size === 0) return false;
    if (!this.sending && !this.held) return true;
    // A tick already being sent is finished before a connection_status.
    if (this.sending) return !isStatus(this.stream.peek()) && this.streamSinceTickEvent < MAX_STREAM_EVENTS_BETWEEN_TICK_EVENTS;
    // A new tick never starts while a connection_status is queued.
    return this.stream.statuses > 0 || this.streamSinceTickEvent < MAX_STREAM_EVENTS_BETWEEN_TICK_EVENTS;
  }

  private sendTickEvent(): void {
    if (!this.sending) {
      const { tick, interfaceEpoch, agentTimeMs, events } = this.held!;
      this.sending = { events: [{ type: 'tick_begin', tick, interfaceEpoch, agentTimeMs }, ...events, { type: 'tick_end', tick }], next: 0, id: this.heldId };
      this.held = null;
    }
    // The state is final before send(), which can offer again (see pumping).
    const event = this.sending.events[this.sending.next++];
    this.streamSinceTickEvent = 0;
    const last = this.sending.next === this.sending.events.length;
    if (last) {
      this.finished = this.sending.id;
      this.sending = null;
    }
    this.send(event);
    // Results waiting for this tick, or an earlier one, join the stream.
    if (last) while (this.waiting.length > 0 && this.waiting[0].after <= this.finished) this.offerStream(this.waiting.shift()!.event);
  }

  private lost(what: keyof DeliveryCounts): void {
    this.own[what]++;
    this.changed = true;
  }

  // Only when a count changed, and at most once a second.
  private statusDue(): boolean {
    if (!this.changed) return false;
    const status = this.status();
    if (same(status, this.sent)) {
      this.changed = false;
      return false;
    }
    const now = this.now();
    if (now - this.statusSentAt < DELIVERY_STATUS_INTERVAL_MS) return false;
    this.statusSentAt = now;
    return true;
  }
}
