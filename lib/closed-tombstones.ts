// KAN-314: the agent writes stream events, connection_closed among them,
// before the rest of a tick a slow client is still receiving. So a close can
// arrive before an older tick that still lists the flow. Only two ticks can
// be that old: the one in progress when the close arrives, and the first one
// to begin after it (the agent's newest at that moment). Every later tick was
// built after the close, so a flow it lists is live, even under the same
// 5-tuple id. A tombstone therefore lasts exactly that long.

export const MAX_CLOSED_TOMBSTONES = 4096;

export class ClosedTombstones {
  // id -> ticks begun since the close. Insertion order is age order.
  private readonly ids = new Map<string, number>();

  close(id: string): void {
    this.ids.delete(id);
    this.ids.set(id, 0);
    if (this.ids.size > MAX_CLOSED_TOMBSTONES) {
      this.ids.delete(this.ids.keys().next().value as string);
    }
  }

  blocks(id: string): boolean {
    return this.ids.has(id);
  }

  /** A tick has begun (`tick_begin`). */
  tickBegun(): void {
    for (const [id, begun] of this.ids) {
      if (begun >= 1) this.ids.delete(id);
      else this.ids.set(id, begun + 1);
    }
  }

  clear(): void {
    this.ids.clear();
  }
}
