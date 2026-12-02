// KAN-314: the agent writes stream events, connection_closed among them,
// before the rest of a tick a slow client is still receiving. So a close can
// arrive before an older tick that still lists the flow. A tombstone hides
// the closed id until a complete tick no longer lists it; then it goes, so a
// later flow that reuses the same 5-tuple id still shows.

export const MAX_CLOSED_TOMBSTONES = 4096;

export class ClosedTombstones {
  // Insertion order is age order, so the first key is the oldest.
  private readonly ids = new Set<string>();

  close(id: string): void {
    this.ids.delete(id);
    this.ids.add(id);
    if (this.ids.size > MAX_CLOSED_TOMBSTONES) {
      this.ids.delete(this.ids.values().next().value as string);
    }
  }

  blocks(id: string): boolean {
    return this.ids.has(id);
  }

  /** A complete tick listed exactly `idsInTick`. */
  tickComplete(idsInTick: ReadonlySet<string>): void {
    for (const id of this.ids) if (!idsInTick.has(id)) this.ids.delete(id);
  }

  clear(): void {
    this.ids.clear();
  }
}
