// KAN-422: historical data for the data layer. No source exists yet (the
// query service is KAN-327/KAN-328); this fixes the rules every source gets:
// only the latest request's answer is used, and a superseded or closed
// request is aborted.

export interface HistoricalSource<Q, R> {
  request(query: Q, signal: AbortSignal): Promise<R>;
}

export class HistoricalSubscription<Q, R> {
  private generation = 0;
  private controller: AbortController | null = null;
  private closed = false;

  constructor(
    private readonly source: HistoricalSource<Q, R>,
    private readonly onResult: (result: R) => void,
    private readonly onError: (error: unknown) => void,
  ) {}

  /** Ask for a new query; the previous request is aborted and its answer ignored. */
  setQuery(query: Q): void {
    if (this.closed) return;
    this.controller?.abort();
    const controller = new AbortController();
    this.controller = controller;
    const generation = ++this.generation;
    const current = () => !this.closed && generation === this.generation;
    this.source.request(query, controller.signal).then(
      (result) => {
        if (current()) this.onResult(result);
      },
      (error) => {
        if (current()) this.onError(error);
      },
    );
  }

  /** Stop: abort any request in flight and ignore whatever it returns. */
  close(): void {
    this.closed = true;
    this.controller?.abort();
    this.controller = null;
  }
}
