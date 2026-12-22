# Client data layer, stage 1 (core and feed) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A per-tab data layer owns the live feed and all live data. The main page reads it through hooks with no visible change, except that the `buffer` command is capped at 10,000.

**Architecture:** Plain-TypeScript `Feed` and `Slice` classes in `lib/datalayer/`, held by a `DataLayer` and exposed through `DataLayerProvider` and `useSyncExternalStore` hooks. The page's feed `useEffect` (`app/page.tsx` ~379–770) moves into `Feed` unchanged in logic. The page's live-data `useState`s become slices. Views still get props from the page in this stage.

**Tech Stack:** Next.js 16, React 19 (`useSyncExternalStore`), TypeScript, vitest + Testing Library (jsdom), Playwright.

**Spec:** `docs/superpowers/specs/2026-12-22-client-data-layer-design.md` (approved 2026-12-22). This plan is stage 1 of 6. Each later stage gets its own plan when it starts.

## Global Constraints

- No visible change apart from the `buffer` ceiling. No wire, relay or agent change. No new dependency. No flag.
- `buffer packets|decrypted|connections <n>`: ceiling **10,000**; defaults stay **100 / 100 / 200**. `buffer connections` remains a display limit; the connections slice keeps every live row.
- KAN-314 is unchanged:
  - ticks apply whole or not at all;
  - ticks older than `interfaceEpoch` are dropped;
  - close tombstones block stale rows;
  - a `connection_status` with `connected:false` resets ticks, tombstones, epoch and last tick;
  - delivery loss clears `DELIVERY_BANNER_CLEAR_MS` after its last rise.
- The feed opens only after `beginSignIn(window)` settles. A 401 reports `signed-out` through `nextSignInState`.
- IO history: mutated in place. Re-renders at most once per animation frame. Snapshot `{ history, version }`.
- `DataLayerProvider` keeps every main-page slice alive (keep-alive subscriptions), so nothing is evicted on the main page.
- The 18 page tests (17 `lib/__tests__/page-*.test.tsx` plus `follow-stream-view.test.tsx`) must pass with **no change to what they assert**. They fake the feed through `setEventStreamFactoryForTests`.
- Tools in this worktree: run `npm ci` first. Use `./node_modules/.bin/{vitest,tsc,eslint,playwright}`. After any Next or Playwright run: `git checkout -- AGENTS.md next-env.d.ts`.

## Review Focus

1. **Strict Mode double mount in dev** (mount, unmount, mount). Exactly one feed is open afterwards, and sign-in is exchanged once. (Task 4 test.)
2. **Agent restart mid-tick** (`connection_status` `connected:false` between `tick_begin` and `tick_end`). The partial tick is never applied, and the next agent's tick 0 is accepted. (Task 3 test.)
3. **`buffer packets 50000`.** It clamps to 10,000, says so, and the slice never holds more than 10,000. (Task 4 test.)
4. **A subscriber that unmounts and remounts within the grace period.** It gets the same data back; nothing is dropped. (Task 1 test.)
5. **A historical response arriving after a newer request, or after unsubscribe.** It is dropped, and the abort signal fired. (Task 2 test.)

---

### Task 1: Slices, the layer registry and `useSlice`

**Files:**
- Create: `lib/datalayer/slice.ts`, `lib/datalayer/store.ts`, `lib/datalayer/hooks.ts`
- Test: `lib/__tests__/datalayer-store.test.ts`, `lib/__tests__/datalayer-hooks.test.tsx`

**Interfaces:**
- Produces:
  - `class Slice<T>` with:
    - `constructor(initial: () => T)`
    - `get(): T` (a stable reference until the next change)
    - `set(next: T | ((prev: T) => T)): void` (no notify if `Object.is(prev, next)`)
    - `subscribe(listener: () => void): () => void`
    - `reset(): void` (back to `initial()`)
  - `class DataLayer` with:
    - `slice<K extends SliceKey>(key: K): Slice<SliceValue<K>>`
    - `retain(key: SliceKey): () => void` (refcount; the release function is idempotent)
    - `readonly graceMs: number` (default **5000**)
  - On release to 0, after `graceMs` with no new `retain`, the slice is `reset()`.
  - `type SliceKey` and `SliceValue<K>`: the map from the spec's slice table (`connections`, `packets`, `decrypted`, `rollups`, `findings`, `bandwidth`, `io`, `layers`, `protocols`, `serviceTimes`, `capture`, `traceroute`, `feedStatus`), typed with today's `lib/types.ts` shapes. Field names follow today's state names (e.g. `capture.agentMode`, `feedStatus.deliveryLoss`).
  - `useSlice<K>(key: K): SliceValue<K>`: `useSyncExternalStore` plus `retain` in an effect.
  - `DataLayerContext` / `useDataLayer(): DataLayer` (throws outside a provider).

- [ ] **Step 1: Write the failing tests**
  - `datalayer-store.test.ts`:
    - `set` with the same value doesn't notify;
    - a new value notifies once and changes `get()` identity;
    - with fake timers, release to 0 then advance 4999 ms keeps data; 5000 ms resets it;
    - release then `retain` within 5000 ms keeps data (Review Focus 4);
    - calling a release function twice decrements once.
  - `datalayer-hooks.test.tsx`:
    - two components reading `useSlice('packets')` re-render on a packets change, and a component reading `feedStatus` does not;
    - `useDataLayer` outside a provider throws `/DataLayerProvider/`.
- [ ] **Step 2: Run** `./node_modules/.bin/vitest run lib/__tests__/datalayer-store.test.ts lib/__tests__/datalayer-hooks.test.tsx`. Expected: FAIL, the modules don't exist.
- [ ] **Step 3: Implement** `slice.ts`, `store.ts`, `hooks.ts` per the Interfaces block. Create slices lazily on first `slice(key)`.
- [ ] **Step 4: Run** the same command. Expected: PASS. Then `./node_modules/.bin/tsc --noEmit` and `./node_modules/.bin/eslint lib/datalayer lib/__tests__/datalayer-*`. Expected: clean.
- [ ] **Step 5: Commit** `KAN-422: data layer slices, registry and useSlice`.

### Task 2: Historical source rules

**Files:**
- Create: `lib/datalayer/historical.ts`
- Test: `lib/__tests__/datalayer-historical.test.ts`

**Interfaces:**
- Produces:
  - `interface HistoricalSource<Q, R> { request(query: Q, signal: AbortSignal): Promise<R> }`
  - `class HistoricalSubscription<Q, R>` with:
    - `constructor(source: HistoricalSource<Q, R>, onResult: (r: R) => void, onError: (e: unknown) => void)`
    - `setQuery(q: Q): void` (aborts the previous request; bumps the generation)
    - `close(): void` (aborts; later results ignored)

- [ ] **Step 1: Write the failing tests**, with a hand-controlled in-memory source:
  - query A then B, B resolves, then A resolves: `onResult` is called once, with B's result;
  - A's signal is aborted when B is set;
  - after `close()`, a resolution calls nothing, and the signal is aborted (Review Focus 5);
  - a rejection from an aborted request doesn't call `onError`.
- [ ] **Step 2: Run** `./node_modules/.bin/vitest run lib/__tests__/datalayer-historical.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement** using a generation counter and one `AbortController` per request.
- [ ] **Step 4: Run** it. Expected: PASS. Then tsc and eslint: clean.
- [ ] **Step 5: Commit** `KAN-422: historical source with stale-response and cancel rules`.

### Task 3: `Feed`, moved out of the page

**Files:**
- Create: `lib/datalayer/feed.ts`
- Modify: `lib/datalayer/store.ts` (the `DataLayer` owns a `Feed`; `start()`, `stop()`, `setBufferLimit`, `on`)
- Test: `lib/__tests__/datalayer-feed.test.ts`

**Interfaces:**
- Consumes: Task 1's `DataLayer` and `Slice`.
- Produces:
  - `DataLayer.start(): void` and `DataLayer.stop(): void`. `start` is idempotent while running. It runs `beginSignIn(window)`, then `openEventStream('/api/stream', …)`. `onUnauthorized` updates `feedStatus.signInState` via `nextSignInState`.
  - `DataLayer.setBufferLimit(kind: 'packets' | 'decrypted' | 'connections', n: number): { applied: number; clamped: boolean }`:
    - it clamps to `BUFFER_CEILING = 10_000`;
    - for packets and decrypted, it truncates the held items;
    - the limits are kept in `feedStatus.bufferLimits` (`{ packets: 100, decrypted: 100, connections: 200 }` initially).
  - `DataLayer.on(type: string, listener: (event: any) => void): () => void`. This is a side channel for the events whose page-owned state moves in later stages. The page still listens for:
    - `interface_changed` (it clears `followConnection` and `interfaceError`);
    - `connection_enrichment` (lookup timers, lookingUp and unavailable ids);
    - `traceroute_hop`, `measurement_state`, `measurement_error` and `geo_hop_update` (traceroute in-flight state and the IP-to-connection map, if the page keeps them; otherwise the traceroute slice takes them).
    - Listeners run after the slices have been updated for that event.
  - `export const BUFFER_CEILING = 10_000` (in `store.ts`).

- [ ] **Step 1: Write the failing tests.** Use `setEventStreamFactoryForTests` with a fake stream, and stub `beginSignIn` to return `null`.
  - A tick with two `connections_snapshot` parts fills `connections` only at `tick_end`. A tick missing a part leaves it unchanged.
  - After `interface_changed` with epoch 2, a tick with epoch 1 is ignored.
  - A `connection_closed` id is not re-added by the next tick's snapshot.
  - `connection_status {connected:false}` between `tick_begin` and `tick_end` drops the partial tick. A following tick 0 from the new agent applies (Review Focus 2).
  - `delivery_status` rises set `feedStatus.deliveryLoss`, which clears after `DELIVERY_BANNER_CLEAR_MS` (fake timers).
  - 150 `packet` events leave 100 packets, newest first.
  - `setBufferLimit('packets', 50000)` returns `{ applied: 10000, clamped: true }`. After 12,000 packets the slice holds 10,000.
  - `setBufferLimit('packets', 10)` truncates to 10 at once.
  - `start()` twice opens one stream. `stop()` closes it.
  - An `io_buckets` burst within one frame bumps the io snapshot version once per animation frame.
  - A malformed event is logged and skipped. The feed keeps processing.
- [ ] **Step 2: Run** `./node_modules/.bin/vitest run lib/__tests__/datalayer-feed.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement `Feed`.**
  - Move `handleMessage`, `applyTick`, `applyEvent`, the delivery-loss accounting and the rollup show helpers (`showEndpoints`, `showConversations`, `trackCurrentHosts`) from `app/page.tsx` into `feed.ts`.
  - Each `setX(...)` becomes `layer.slice(key).set(...)`.
  - The refs (`closedTombstones`, `interfaceEpoch`, `lastTick`, `endpointRows`, `conversationRows`, `rollupEnrichment`) become `Feed` fields.
  - Keep each comment with the code it explains.
  - Batch a tick's slice writes in one synchronous pass; React batches the re-renders.
- [ ] **Step 4: Run** it. Expected: PASS. Then tsc and eslint: clean.
- [ ] **Step 5: Commit** `KAN-422: Feed owns the live connection and tick handling`.

### Task 4: `DataLayerProvider` and the page on the layer

**Files:**
- Create: `lib/datalayer/provider.tsx`
- Modify: `app/page.tsx`. Remove the feed `useEffect` and the live-data `useState`s and refs Task 3 moved. Read slices with `useSlice`. Make the `buffer` command call `setBufferLimit`.
- Test: `lib/__tests__/datalayer-provider.test.tsx`. Add one case to `lib/__tests__/page-command-bar-capture.test.tsx`.

**Interfaces:**
- Consumes: Tasks 1 and 3.
- Produces: `<DataLayerProvider retainAll>`. It creates one `DataLayer` in a `useState` initializer, calls `start()` in an effect and `stop()` in the cleanup. With `retainAll`, it `retain`s every `SliceKey` for its lifetime.

- [ ] **Step 1: Write the failing tests.**
  - `datalayer-provider.test.tsx`: under `<StrictMode>`, after mount there is exactly one open fake stream, and `beginSignIn` was called with the same window, whose shared exchange makes one sign-in (Review Focus 1). On unmount, the stream is closed.
  - The new page case: `runCommand('buffer packets 50000')` shows the alert text `buffer packets: limited to 10,000.`, and after 10,050 packet events the packets view's count reads 10,000 (Review Focus 3).
  - Ruling: the page has no command reply line. The clamp notice uses the existing `controlError` banner.
- [ ] **Step 2: Run** `./node_modules/.bin/vitest run lib/__tests__/datalayer-provider.test.tsx lib/__tests__/page-command-bar-capture.test.tsx`. Expected: the new cases FAIL.
- [ ] **Step 3: Implement** the provider, and wrap the page's content in `<DataLayerProvider retainAll>`.
  - The page is the provider's parent, so the hook-reading body moves into an inner component in the same file.
  - The page subscribes through `layer.on` for the side-channel events listed in Task 3.
  - The storage listener and recovery link read `feedStatus.signInState`.
- [ ] **Step 4: Run** the 18 page tests and the new tests: `./node_modules/.bin/vitest run lib/__tests__/page- lib/__tests__/follow-stream-view.test.tsx lib/__tests__/datalayer-`. Expected: all PASS, with no edit to any existing assertion. A failing existing test means the move changed behavior: find and fix the cause; never edit the assertion.
- [ ] **Step 5: Commit** `KAN-422: main page reads live data from the data layer; buffer ceiling 10,000`.

### Task 5: Memory measurement, docs and full checks

**Files:**
- Create: `lib/__tests__/datalayer-memory.test.ts`
- Modify: `.ai/TEST_STATUS.md`

- [ ] **Step 1: Write the test.**
  - Drive one `DataLayer` (fake stream) with **1,000,000** synthetic events:
    - packets, decrypted payloads and findings;
    - one complete tick every 1,000 events (snapshot of 200 connections, endpoint and conversation rollups, `io_buckets`).
  - Subscribe **20** listeners spread across slices.
  - Assert, every 100,000 events, that `packets`, `decrypted` and `connections` stay at or under their caps.
  - Get `gc` via `v8.setFlagsFromString('--expose-gc')` plus `vm.runInNewContext('gc')`. Assert that `heapUsed` after the run, after `gc()`, is within **+20 MB** of `heapUsed` after `gc()` at 100,000 events.
  - Print both numbers.
  - Mark it `it.skipIf(!process.env.MEASURE && process.env.CI !== 'true')` only if it takes over 30 s locally. Otherwise it always runs.
- [ ] **Step 2: Run** `./node_modules/.bin/vitest run lib/__tests__/datalayer-memory.test.ts`. Expected: PASS, printing the two heap numbers.
- [ ] **Step 3: Full checks:**
  - `./node_modules/.bin/vitest run` (only the 5 known macOS `follow-replay-audit` failures allowed);
  - tsc;
  - `npm run lint`;
  - `E2E_PRODUCTION=1 ./node_modules/.bin/playwright test`, then with `-c playwright.relay-auth.config.ts`, then `-c playwright.dashboards.config.ts`;
  - `node .github/scripts/check-agent-docs-sync.mjs`;
  - the bind grep from `CLAUDE.md` §4.
- [ ] **Step 4:** Record results and the heap numbers in `.ai/TEST_STATUS.md`.
- [ ] **Step 5: Commit** `KAN-422: stage 1 memory measurement and test status`.
