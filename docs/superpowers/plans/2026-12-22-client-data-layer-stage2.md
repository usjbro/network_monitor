# Client Data Layer, Stage 2 (Connections Group) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The Connections tab gets its data and actions from the data layer and its own hooks, not from `app/page.tsx`. Enrichment, traceroute, TCP graphs and Follow Stream leave the page.

**Architecture:**
- Enrichment and traceroute hold state that other views share (the Hosts table uses the same lookups; traceroute hops arrive on the feed), so they become controllers owned by the layer, with slices and a hook each.
- TCP graphs and Follow Stream are UI state of the Connections tab that must survive a tab switch (an open TCP graph panel is still open on return, `page-tcp-graphs.test.tsx`), so they become hooks the page calls.
- A new container `components/ConnectionsTab.tsx` reads slices and takes the two hooks' results, and renders the existing views with their existing props. `ConnectionsView`, `FollowStreamView`, `TcpGraphsView` and `FlowLadderView` don't change, so their 12 component test files don't either.
- The control error banner text moves into a slice, because the controllers report into it.

**Tech Stack:** TypeScript, React 19, vitest + jsdom, Playwright.

**Spec:** `docs/superpowers/specs/2026-12-22-client-data-layer-design.md` (approved 2026-12-22), stage 2. Stage 1 is merged (#435).

## Global Constraints

- No flag, no dependency, no wire change, no visible change.
- The 18 page tests and the Playwright suites (default, relay-auth, dashboards) pass. Tests change only where a prop moved to a hook, never in what they assert on screen.
- Moved logic keeps its exact behaviour: KAN-290 (a request the server refused fails at once), KAN-317/319/323 (clear semantics), the 25 s lookup timeout, trace owner hand-back.
- Lint rules `react-hooks/refs` and `react-hooks/immutability`: never assign to a hook result or ref outside an effect or handler; layer state changes go through methods.
- This stage moves the Follow Stream data path, so it runs the Follow Stream acceptance checks (`CONTRIBUTING.md`).

## Review Focus

1. **An enrichment result after `enrich clear`** is ignored until enrichment is turned on again, then applies (KAN-323).
2. **Two lookups for one connection:** the older one's timeout or failed POST must not mark the newer one unavailable.
3. **A trace whose start POST fails after hops have arrived** keeps those hops; with none, the previous trace and owner come back.
4. **An open TCP graph panel survives leaving and returning to the Connections tab;** polling stops while away and resumes on return.
5. **Follow Stream closes** on an interface switch, on leaving the Connections tab, on `reset`, and when its row's selection changes.

---

### Task 1: Control error banner in the layer

**Files:** Modify `lib/datalayer/slices.ts`, `lib/datalayer/store.ts`, `app/page.tsx`. Test `lib/__tests__/datalayer-store.test.ts`.

**Interfaces:** Produces slice `controlError: string | null` (not evictable); `DataLayer.setControlError(message: string | null)`, `DataLayer.clearControlErrorStartingWith(prefix: string)`, `DataLayer.clearOwnControlError(label: string)` (prefix `${label} request failed`).

- [ ] Test: `clearControlErrorStartingWith('Enrichment ')` clears "Enrichment control request failed." and leaves "Traceroute request failed."; `clearOwnControlError('Traceroute')` clears the latter. Run; expect FAIL.
- [ ] Implement; the page's `controlError` state and its two clear helpers become the slice and these methods.
- [ ] Run the store test and `page-control-errors.test.tsx`; expect PASS. Commit.

### Task 2: Enrichment controller

**Files:** Create `lib/datalayer/enrichment.ts`; modify `store.ts`, `slices.ts`, `hooks.ts`, `app/page.tsx`. Test `lib/__tests__/datalayer-enrichment.test.ts`.

**Interfaces:**
- Slices (not evictable): `enrichmentMode: 'off' | 'on-demand' | 'background'`, `disclosureText: string | null`, `lookingUpIds: Set<string>`, `unavailableIds: Set<string>`.
- `class EnrichmentController` at `layer.enrichment`: `requestLookup(connectionId, remoteAddr)`, `control(action: 'enable' | 'disable' | 'enable_background' | 'disable_background' | 'clear'): Promise<void>`, `dismissDisclosure()`. It owns the lookup timers, and the `connection_enrichment` listener moves from the page into it. `enrichmentCleared` moves here from `DataLayer`.
- `useEnrichment(): { mode, disclosureText, lookingUpIds, unavailableIds, requestLookup, control, dismissDisclosure }`.

- [ ] Tests (fake timers, `relayFetch` stubbed through `global.fetch`):
  - A lookup with no result becomes unavailable at 25,000 ms, not 24,999.
  - A result clears looking-up and unavailable.
  - A lookup whose POST returns 503 is unavailable at once and sets "Ownership lookup request failed (HTTP 503)."
  - A second lookup for the same id isn't ended by the first one's timer.
  - After `control('clear')`, a result is ignored; after `control('enable')`, it applies.
  - A clear answered with 500 `{"error":"clear timed out"}` still resets and shows the disk-wait message.
  
  Run; expect FAIL.
- [ ] Move the code from the page (`resetAfterClear`, `enrichmentControl`, `requestLookup`, `LOOKUP_TIMEOUT_MS`, the listener) into the controller, unchanged apart from where it writes. The page's `enrich` commands and both views take values from `useEnrichment()`.
- [ ] Run the new test and all page tests; expect PASS. Commit.

### Task 3: Traceroute controller

**Files:** Create `lib/datalayer/traceroute.ts`; modify `store.ts`, `hooks.ts`, `app/page.tsx`. Test `lib/__tests__/datalayer-traceroute.test.ts`.

**Interfaces:** `layer.traceroute.start(connectionId, remoteAddr)`; `traceTargets` moves from `DataLayer` into it; `useTraceroute(): { traceroute, traceInFlight, start }`.

- [ ] Tests:
  - `start` empties that connection's hops and marks it in flight.
  - A 500 start with no hops yet puts back the previous hops and the previous owner.
  - A 500 start after a hop has arrived keeps the hop.
  - A hop for the target goes to the connection that started the trace (fed through the feed).
  
  Run; expect FAIL.
- [ ] Move `handleTraceRoute` from the page, unchanged apart from where it writes.
- [ ] Run the new test, `page-traceroute-hop-handling.test.tsx` and `connections-view-traceroute.test.tsx`; expect PASS. Commit.

### Task 4: `useTcpGraphs` and `useFollowStream`

**Files:** Create `lib/datalayer/use-tcp-graphs.ts`, `lib/datalayer/use-follow-stream.ts`; modify `app/page.tsx`. Test `lib/__tests__/datalayer-connection-hooks.test.tsx` (`renderHook` inside a provider).

**Interfaces:**
- `useTcpGraphs(live: boolean): { openFor: string | null, state: TcpGraphState | null, error: number | null, tab: PanelTab, setTab, open(connectionId, tab?), close() }`. It owns the `TcpSamplesPoller` (started while `live`, stopped otherwise), as the page does today.
- `useFollowStream(): { connection: NetworkConnection | null, follow(c), close(), closeOnSelectionChange(id?) }`, closing on the layer's `interface_changed`.

- [ ] Tests:
  - `open('c1')` gives an empty state for c1; `open('c1')` again keeps the state.
  - With `live` false, no samples fetch happens; with true, one does.
  - `interface_changed` closes Follow Stream.
  - `closeOnSelectionChange('other')` closes it; `closeOnSelectionChange` with the same id keeps it.
  
  Run; expect FAIL.
- [ ] Move the code; the page calls both hooks and its tab change, `reset` and the reset button call `follow.close()`.
- [ ] Run the new test plus `page-tcp-graphs.test.tsx`, `page-flow-ladder.test.tsx` and `follow-stream-view.test.tsx`; expect PASS. Commit.

### Task 5: `ConnectionsTab` container

**Files:** Create `components/ConnectionsTab.tsx`; modify `app/page.tsx`. Test `lib/__tests__/connections-tab.test.tsx`.

**Interfaces:**

`ConnectionsTab({ theme, displayFilter, tcpGraphs, follow, onOpenFrame })`:
- It reads `connections`, `interfaceLoading`, the staleness slices, `captureStats`, `bufferLimits`, `findings` and `packets` with `useSlice`.
- It calls `useEnrichment()` and `useTraceroute()`.
- It renders `FollowStreamView`, `ConnectionsView`, and `TcpGraphsView` with `FlowLadderView`, with the props the page passes today.
- Staleness (`staleSince`) becomes a shared helper, `useStaleSince()` in `hooks.ts`, used by the page and the container.

- [ ] Test, under a provider with slices set directly: the container shows the connection rows; with `interfaceLoading` true it shows the loading state; it renders no Follow Stream panel without one. Run; expect FAIL.
- [ ] Implement. The page renders `<ConnectionsTab …/>` for the Connections tab, and the props it no longer needs go.
- [ ] Run all page tests, the connections-view tests and the new test; expect PASS. Commit.

### Task 6: Checks and test status

- [ ] `./node_modules/.bin/vitest run` (only the 5 known macOS `follow-replay-audit` failures), `tsc --noEmit`, `npm run lint`.
- [ ] `E2E_PRODUCTION=1` Playwright: default, `-c playwright.relay-auth.config.ts`, `-c playwright.dashboards.config.ts`.
- [ ] Follow Stream acceptance:
  - `npm run build`;
  - `python3 .github/scripts/test_follow_stream_live.py`;
  - `cargo test --locked --test follow_replay -- --test-threads=1`;
  - `cargo test --locked --test follow_loopback --no-run`;
  - `./node_modules/.bin/playwright test --config playwright.follow-real.config.ts`.
  
  The live recapture with `setcap` is Linux-only; on macOS, record it as not run.
- [ ] `check-agent-docs-sync.mjs`, `check-catalog.mjs`, the bind grep.
- [ ] Record the results in `.ai/TEST_STATUS.md`. Commit `KAN-422: stage 2 test status`.
