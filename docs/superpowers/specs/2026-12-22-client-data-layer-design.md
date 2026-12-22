# Client data layer (KAN-422, dashboard D5) — design

Status: approved by James 2026-12-22, with the `buffer` ceiling at 10,000. Runbook: `.ai/DASHBOARD_RUNBOOK.md`, Phase 4.

## Intent

`app/page.tsx` (1,728 lines, about 60 `useState`/`useRef` values) opens the one live feed (`/api/stream`), parses every event and keeps every piece of client data itself, then passes slices down to 13 views as props. The dashboard work needs data that gadgets can subscribe to on their own (KAN-421, KAN-423), with bounded memory, shared work, cancellation and no stale overwrites. This issue builds that data layer and rewrites the main page around it, so there is one owner of live data and `app/page.tsx` becomes a thin layout.

James chose (2026-12-22): **rewrite the main page around the layer** (option C), **staged** (approach 2): the layer first, then views move over a group at a time, each step its own PR.

## Goals

- One data layer per browser tab that owns the live feed connection, tick assembly and every piece of live data the page keeps today.
- Views (and later gadgets) read data by subscribing to named slices through hooks, not through props from the page.
- Subscriptions to the same slice are shared: one copy of the data, however many readers.
- Every slice has a cap. Memory stays bounded however long the feed runs and however many subscribers there are.
- A slice nobody subscribes to stops retaining data and is freed (eviction).
- Unsubscribing cancels any request a subscription started.
- A response to an older request never replaces data from a newer one (historical); data from before an interface switch never replaces data after it (live, today's `interfaceEpoch` rule).
- Measured: memory stays bounded with 20 subscribers under sustained replay (acceptance criterion).
- At the end, `app/page.tsx` holds layout, tab selection and wiring only.

## Non-goals

- No visible change to the main page (one exception, below). Same views, same behavior, same text.
- No wire protocol change. No relay or agent change.
- No historical backend. The query service is KAN-327/KAN-328. This issue defines the historical source interface and its stale-response and cancellation rules, tested with an in-memory source; nothing real sits behind it yet.
- No gadget data binding (KAN-421). The dashboard page does not open the feed in this issue.
- No new dependency (no Zustand, Redux, TanStack Query).
- No change to the per-tab delivery bounds on the relay (KAN-314).

## Anti-goals

- A regression in the main page that the existing tests would have caught. The 18 page-level jsdom tests and the Playwright suites must pass unchanged in behavior at every stage.
- Two feeds per tab, or a second parse of each event.
- A store of record in the browser. The layer's buffers are rolling views of recent data, as today.
- A cap raised above today's value (Standing Rule 7).

## The one visible change (approved: 10,000)

The `buffer packets|connections|decrypted <n>` command (`app/page.tsx` ~1233) accepts any positive integer today, so one tab's packet or decrypted buffer can grow without bound. The goal "memory stays bounded" needs a ceiling. James approved (2026-12-22): clamp at 10,000 packets, 10,000 decrypted segments and 10,000 connection display rows (a display limit, since the connections slice holds every live row anyway), and say so in the command's reply ("buffer packets: limited to 10,000"). Defaults stay 100 / 200 / 100. This only lowers what was unbounded.

## Constraints

- KAN-314 delivery semantics are unchanged: a tick's state events apply whole or not at all (`lib/tick-assembler.ts`), ticks from before an interface switch are dropped, close tombstones block stale rows (`lib/closed-tombstones.ts`), a `connection_status` disconnect resets ticks, tombstones and epochs, and the delivery-loss banner and staleness marker behave as now.
- Sign-in (KAN-105): the feed opens only after `beginSignIn` settles; a 401 reports `signed-out` through the existing path.
- The IO graph re-renders at most once per animation frame (JAM-18 spec D8). `e2e/io-graph.spec.ts` enforces its one-frame budget in production builds.
- CSP `style-src 'self'`: unaffected (no new inline styles).
- The `--webpack` flags and `next.config.ts` are untouched.
- Follow Stream: moving its data path counts as a Follow Stream change, so that stage also runs the real-agent checks in `CONTRIBUTING.md` ("Follow Stream acceptance").
- TLS decrypted segments stay in memory only, capped, as now.

## Approaches considered

1. **All at once, one PR.** A new layer and a new page together. Nothing ships until everything works; a regression is hard to find in a diff that size. Rejected.
2. **Layer first, then move views over a group at a time.** Each PR keeps every suite green, so a regression shows in the PR that caused it. **Chosen.**
3. **A second page beside the old one, switched over at parity.** Instant rollback, but every fix lands twice until the switch; suits a redesign more than a rewrite that changes nothing visible. Rejected.

Store: hand-written on React's `useSyncExternalStore` (my call). No dependency, easy to cap and measure.

## Design

### Pieces

- **`lib/datalayer/feed.ts` — `Feed`.** Plain TypeScript, no React. Owns the one `openEventStream('/api/stream')` connection, the `TickAssembler`, close tombstones, interface epoch, last tick, delivery-loss accounting and the old-agent warning — everything the page's feed `useEffect` (lines ~379–770) does before it calls `setState`. It routes each mapped stream event, and each complete tick as one batch, to the slices. Exactly the same parsing and validation as today (`lib/agent-mapping.ts`); the code moves, it is not rewritten.
- **`lib/datalayer/slice.ts` — `Slice<T>`.** One kind of data: its current value, a reducer for the events it cares about, a cap, a version, and a subscriber set. `getSnapshot()` returns an immutable value that only changes identity when the data changes, so `useSyncExternalStore` re-renders only readers of that slice.
- **`lib/datalayer/store.ts` — `DataLayer`.** Holds the `Feed` and a registry of slices by key. Reference-counts subscribers per slice. When a slice's count drops to zero it stops retaining and frees its data after a short grace period (builder picks, about 5 s). One `DataLayer` per tab, created by `DataLayerProvider` (React context) mounted by the main page.
- **Retention on the main page (my call).** `DataLayerProvider` on the main page holds a keep-alive subscription to every slice the page retains today, so packets, findings, bandwidth and IO history, decrypted segments and the rest keep accumulating whichever tab is open, exactly as now. Eviction therefore only frees slices nobody holds: in practice, future gadget-only slices. Feed-level state (tick assembler, tombstones, interface epoch, last tick, delivery-loss accounting) lives in `Feed`, outside any slice, and is never evicted.
- **Lifecycle (my call).** `DataLayerProvider` creates the `DataLayer` once (`useState` initializer; constructing it opens nothing) and calls `layer.start()` in an effect and `layer.stop()` in its cleanup, so Strict Mode's mount, unmount, mount never leaves two feeds. `start()` runs today's sign-in sequence: `beginSignIn(window)`, which already hands a second call the same exchange, then opens the feed. Sign-in state moves into the layer and is read with `useFeedStatus()`; the storage listener and the recovery link read it there.
- **`lib/datalayer/hooks.ts`.** `useSlice(key)` (subscribe and read), `useFeedStatus()` (connected, stale, delivery loss, interface loading, sign-in state), and `useControl()` (the `/api/control` sender with today's per-action sequence numbers, `controlSeq`).
- **`lib/datalayer/historical.ts` — `HistoricalSource` interface.** `request(query, signal): Promise<Result>`. A historical subscription records a generation number per request and drops any response whose generation isn't the latest; unsubscribing or changing the query aborts the in-flight request through its `AbortController`. Tested with an in-memory source; no real implementation in this issue.

### Slices (from today's page state)

| Slice | Today's state | Cap |
|---|---|---|
| connections | `connections`, close tombstones | all live rows (KAN-314); display limit from `buffer connections` |
| packets | `packets`, `packetBufferLimit` | `buffer packets` (default 100, ceiling above) |
| decrypted | `decryptedSegments`, `decryptedBufferLimit` | `buffer decrypted` (default 100, ceiling above) |
| rollups | `endpoints`, `conversations`, row refs, rollup enrichment | the agent's rollup size |
| findings | `findings` | today's handling, builder checks for a cap; add one if none |
| bandwidth | `historyRx`, `historyTx` | today's history length |
| io | `ioHistory`, `ioStatus`, `ioVersion` | today's IO history bounds; rAF-batched notify |
| layers | `liveLayers` | fixed (7 layers) |
| protocols, serviceTimes | `protocolHierarchy`, `serviceTimes` | latest snapshot |
| capture | `agentMode`, `captureFileStatus`, `captureStats`, `stats`, `captureConfig`, `availableInterfaces` and their error strings | latest values |
| traceroute | `traceroute`, `traceInFlight`, `targetIpToConnectionId` | today's bounds |
| feedStatus | `agentConnected`, `lastCompleteTickAt`, `stale`, `interfaceLoading`, `deliveryLoss`, `signInState` | latest values |

Enrichment, TCP graph polling and Follow Stream are request/response features, not feed slices. They move into their own hooks (`useEnrichment`, `useTcpGraphs`, `useFollowStream`) in the stages below. UI state (`activeTab`, theme, CRT, selected layer, install dialog, display filter, IO drill, focus) stays React state, in the page or in the view that owns it.

### Snapshots and notification

- Slices notify synchronously when an applied stream event or tick changes them; React batches the re-renders as it does today. If a page test depends on exact timing, keep today's timing rather than change the test.
- Arrays the page already replaces on each change (packets, connections, decrypted segments, findings, bandwidth) stay copy-on-change, as now: the snapshot is the new array.
- The IO history keeps today's in-place mutation and once-per-frame notify. Its snapshot is a small wrapper `{ history, version }` whose identity changes when the version does (my call: copying the history per frame would break `e2e/io-graph.spec.ts`'s one-frame budget).

### Writes and controls

- The page never keeps a local copy of slice data. Every write the page does today goes through the layer from stage 1 on, for example `layer.setBufferLimit('packets', n)`, which also truncates what the packets slice holds, as `buffer packets <n>` does now.
- The `buffer` limits are one setting per tab, held in the layer: lowering the packet limit drops packets for every reader. `buffer connections` stays a display limit only (KAN-314): the connections slice holds every live row and the view shows the first n.
- `useControl()` moves today's `/api/control` sender as is, including the per-action sequence numbers (`controlSeq`), error text and retry behavior; `page-control-errors.test` passes unchanged.
- Cross-cutting data (`captureConfig`, `availableInterfaces`, layers) is read with `useSlice` wherever it's needed from stage 1; the stage groupings only decide when each view stops receiving it as a prop.

### Page tests

The page tests fake the feed through `setEventStreamFactoryForTests` (`lib/__tests__/helpers/page-harness.ts`). `Feed` calls `openEventStream`, so the harness keeps working unchanged. The 18 tests are the 17 `page-*.test.tsx` files plus `follow-stream-view.test.tsx`, which also renders the page.

### Stages (one PR each)

1. **Core and feed.** `Feed`, `Slice`, `DataLayer`, `DataLayerProvider`, `useSlice`, `useFeedStatus`, the historical interface and rules, and the `buffer` ceiling. The page's feed `useEffect` is replaced by the layer; the page reads every slice through hooks and still passes props to views. Unit tests for the layer (tick whole-or-nothing, epoch filtering, tombstones, reset on disconnect, refcount and eviction, caps, stale-response and cancel rules). The memory measurement (below), first version.
2. **Connections group.** ConnectionsView, FollowStreamView, TcpGraphsView, FlowLadderView and traceroute read their own slices and hooks; `useFollowStream`, `useTcpGraphs`, and traceroute/enrichment state move out of the page. Runs the Follow Stream acceptance checks.
3. **Packets group.** PacketStreamView, decrypted content and the IO drill into packets.
4. **Rollups group.** EndpointsView, ProtocolMatrixView, ServiceTimeView.
5. **Overview group.** DashboardView, LayerDetailView, IoGraphView, FindingsPanel and the capture status surfaces.
6. **Controls and finish.** Command bar and controls into `useControl` and small focused hooks; `app/page.tsx` is layout, tab selection and wiring (target under 300 lines). Final memory measurement. Docs: `docs/architecture.md` data flow.

Each stage: the 18 page tests and the Playwright suites (default, relay-auth, dashboards) pass; tests change only where a prop moved to a hook, never in what they assert on screen.

### Memory measurement

A vitest test drives one `DataLayer` with a synthetic replay (builder picks the shape: at least 1,000,000 mixed events, including packets, decrypted segments, snapshots and rollups) with 20 subscribers on mixed slices, and asserts:
- every slice's retained item count stays at or under its cap throughout;
- heap after the run (`process.memoryUsage().heapUsed` after a forced GC, `--expose-gc`) is within a fixed margin of heap after the first 10% of events.
Results go in `.ai/TEST_STATUS.md` with the numbers. Stage 6 repeats it against the finished page.

## Rollout and rollback

No flag (my call): this rewrite changes nothing visible apart from the `buffer` ceiling, and a flag would mean keeping both data paths alive through every stage, which is approach 3 by another name. Each stage is a revert-safe PR.

## Left to the builder

- File and type names inside `lib/datalayer/`.
- The eviction grace period, and the exact ceiling wording in the command reply.
- How views obtain hooks during the transition (a view may take props in one stage and hooks in the next).
- The synthetic replay's shape and the heap margin, as long as both are written in the test and in `.ai/TEST_STATUS.md`.
