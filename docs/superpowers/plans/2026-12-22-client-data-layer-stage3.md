# Client Data Layer, Stage 3 (Packets Group) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The Packets tab gets its data from the data layer, and the IO-graph drill and ladder-frame focus leave `app/page.tsx` for a hook.

**Architecture:**
- The IO drill and the focused frame are opened from other tabs (IO graph, Connections ladder) and shown on the Packets tab, so they are state above the tab: a hook `usePacketNav()` the page calls. Its open functions read the IO history, series status and packets from the layer at click time (`layer.slice(k).get()`), as the page's code did from its render-time copies.
- A container `components/PacketsTab.tsx` reads packets, decrypted segments, findings, capture stats and the packet buffer limit itself and renders `PacketStreamView` with its existing props. `PacketStreamView` doesn't change, so its 11 component test files don't either.
- `timed` moves from `components/IoGraphView.tsx` to `lib/io-graph.ts` (SonarCloud S7788: `lib/` must not import `components/`); the view re-exports it.
- The page still reads `packets` (F4 tab count, `clear`, `reset`) and `decryptedSegments` (the always-visible decrypting banner); the banner moves with the capture status surfaces in stage 5, the count and controls in stage 6.

**Tech Stack:** TypeScript, React 19, vitest + jsdom, Playwright.

**Spec:** `docs/superpowers/specs/2026-12-22-client-data-layer-design.md` (approved 2026-12-22), stage 3. Stages 1 and 2 are merged (#435, #436).

## Global Constraints

- No flag, no dependency, no wire change, no visible change.
- The 18 page tests and the Playwright suites (default, relay-auth, dashboards) pass. Tests change only where a prop moved to a hook, never in what they assert on screen.
- Moved logic keeps its exact behaviour: JAM-18 Task 4 drill (counts captured at click time, series filter replaces the shared display filter, a bad filter shows its error), KAN-130 P7 frame focus (the two refusal messages, an open drill is cleared).
- Lint rules `react-hooks/refs` and `react-hooks/immutability`: never assign to a hook result or ref outside an effect or handler.
- No Follow Stream data path changes, so the Follow Stream acceptance checks don't apply.

## Review Focus

1. **A drill opened, then the IO history moves on:** the header keeps the counts from the click; the time range doesn't follow the live edge.
2. **A ladder frame that has left the buffer** answers "This frame has left the packet view." and stays on Connections.
3. **A ladder frame hidden by the display filter** answers "That frame is hidden by the display filter." and stays on Connections.
4. **Opening a ladder frame while a drill is open** clears the drill, so the frame isn't hidden by the drill's range.
5. **`buffer packets <n>` while on the Packets tab** truncates the list and the header shows the new limit.

---

### Task 1: `timed` in `lib/io-graph.ts`

**Files:** Modify `lib/io-graph.ts`, `components/IoGraphView.tsx`, `lib/datalayer/feed.ts`. Test `lib/__tests__/io-graph-timed.test.ts`.

**Interfaces:** Produces `timed<T>(name: string, fn: () => T): T` exported from `lib/io-graph.ts`; `components/IoGraphView.tsx` re-exports it.

- [ ] Test: `timed('x', () => 42)` returns 42 and records one `performance` measure named `x`; with `performance.measure` throwing it still returns the result. Run; expect FAIL (not exported).
- [ ] Move the function body unchanged; `feed.ts` imports it from `@/lib/io-graph`. `grep -rn "@/components" lib/datalayer` prints nothing.
- [ ] Run the test and `datalayer-feed.test.ts`; expect PASS. Commit.

### Task 2: `usePacketNav()`

**Files:** Create `lib/datalayer/use-packet-nav.ts`. Test `lib/__tests__/datalayer-packet-nav.test.tsx`.

**Interfaces:**
- `type PacketDrill = { timeRange: { fromMs: number; toMs: number }; header: DrillHeader; predicate?: CompiledDisplayFilter }`.
- `usePacketNav(): { drill: PacketDrill | null; focusPacketId: string | undefined; openDrill(seriesId: string, interval: IoInterval, startMs: number): boolean; openFrame(packetId: string, shared?: CompiledDisplayFilter): string | null; clearDrill(): void; clearFocus(): void }`. Every function is stable across renders (`useCallback`).
- `openDrill` is the page's `openIoDrill` without the tab switch: false when `drillDown` finds nothing. `openFrame` is `openLadderFrame` without the tab switch: the refusal message, or null after clearing the drill and setting the focus. The caller switches tabs on success.

- [ ] Tests (renderHook under `DataLayerProvider`, slices seeded through `layer.slice(k).set`):
  - `openFrame` for an id not in `packets` returns "This frame has left the packet view." and sets no focus.
  - `openFrame` with a predicate that rejects the frame returns "That frame is hidden by the display filter."
  - `openFrame` with a drill open clears it and sets `focusPacketId`; `clearFocus` unsets it.
  - `openDrill` on a series whose filter is `tcp.port ==` (bad) sets `header.filterError` with the position, and no predicate.
  - `openDrill` for a series id the history doesn't hold returns false and leaves `drill` null.
  - A drill keeps its header after more IO buckets are written to the layer.
- [ ] Run; expect FAIL (module missing). Implement. Run; expect PASS. Commit.

### Task 3: `PacketsTab` and the page

**Files:** Create `components/PacketsTab.tsx`; modify `app/page.tsx`. Test `lib/__tests__/packets-tab.test.tsx`.

**Interfaces:**
- Consumes `usePacketNav()` (Task 2).
- `PacketsTab({ theme, displayFilter, nav }: { theme: ThemeConfig; displayFilter: { expression: string; predicate: CompiledDisplayFilter } | null; nav: PacketNav })`. Reads `packets`, `decryptedSegments`, `findings`, `captureStats`, `bufferLimits` with `useSlice`; "clear" sets the packets slice to `[]`. While `nav.drill` is set, its predicate and filter replace the shared display filter, as now.
- The page calls `usePacketNav()`; `openIoDrill` and `openLadderFrame` become one-liners that call `nav.openDrill` / `nav.openFrame(id, displayFilter?.predicate)` and switch to Packets on success. `ioDrill`, `focusPacketId` and their setters leave the page; `<PacketsTab …/>` replaces the `PacketStreamView` block. `export type PacketNav = ReturnType<typeof usePacketNav>`.

- [ ] Tests (render under `DataLayerProvider`):
  - Packets in the slice render as rows; clicking the clear control empties the slice.
  - `bufferLimits.packets = 50` shows the 50 limit in the header (the text `PacketStreamView` already prints).
  - With a drill whose filter is `udp`, a TCP packet is hidden though the shared display filter is null.
- [ ] Run; expect FAIL. Implement and switch the page. Run the new test, `page-io-graph-drill.test.tsx`, `page-flow-ladder.test.tsx`, `page-command-bar-capture.test.tsx`; expect PASS. Commit.

### Task 4: Verification and test status

- [ ] `npx vitest run` (only the 5 known `follow-replay-audit` failures), `tsc --noEmit`, `npm run lint`.
- [ ] Playwright on production builds: default (includes `e2e/io-graph.spec.ts` frame budget), relay-auth, dashboards. `git checkout -- AGENTS.md next-env.d.ts` after.
- [ ] `check-agent-docs-sync`, `check-catalog`, the bind grep (prints nothing).
- [ ] `.ai/TEST_STATUS.md`: stage 3 entry with the numbers and the page's line count. Commit.
