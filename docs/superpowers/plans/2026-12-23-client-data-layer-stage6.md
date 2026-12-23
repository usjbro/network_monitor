# Client Data Layer, Stage 6 (Controls and Finish) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The command bar and controls move into `useControl` and small focused hooks; `app/page.tsx` becomes layout, tab selection and wiring, under 300 lines. Final memory measurement and docs.

**Architecture:**
- `lib/datalayer/use-control.ts`: `useControl()` returns the page's control senders, moved unchanged: pause/resume, GeoIP, `postControl` with its per-label sequence numbers (KAN-290), and the named capture filter, snaplen, capture file and interface senders. `sendIoSeries` moves here from `components/IoTab.tsx` (stage 5 minor: a non-component export in a component file).
- `lib/command-bar.ts`: `parseCommand(cmdStr)` turns a command line into a typed `Command` (or `null`), with `parseCaptureOption` moved unchanged. Pure, so the parsing rules get unit tests.
- `lib/datalayer/use-commands.ts`: `useCommands(ui)` returns the command handler: parse, then run the command through `useControl`, the layer, enrichment and the page's UI callbacks.
- Small hooks: `useDisplayFilter()` (the display filter and its error), `useSignInSync()` (KAN-105 sign-in state, the storage listener and the 401 listener; returns the state), `useStaleTimer()` (KAN-314 stale flag). `DataLayer.clearLiveBuffers()` empties connections, packets, decrypted segments and findings (Reset and `reset`).
- Components: `TabBar` (the F1–F8 bar; reads its counts from the layer), `AppHeader` (reads stats, capture config, capture file status and interfaces, and sends the interface controls), `EnrichmentDisclosure` (the disclosure banner).
- `usePacketNav` retains `packets` (stage 3 minor), since the page no longer reads the F4 count.
- `docs/architecture.md` §3 and the Project Map line in `CLAUDE.md` and `AGENTS.md` say where client state lives now.

**Tech Stack:** TypeScript, React 19, vitest + jsdom, Playwright.

**Spec:** `docs/superpowers/specs/2026-12-22-client-data-layer-design.md` (approved 2026-12-22), stage 6. Stages 1–5 are merged (#435–#439).

## Global Constraints

- No flag, no dependency, no wire change, no visible change.
- The 18 page tests and the Playwright suites (default, relay-auth, dashboards) pass. Tests change only where a prop moved to a hook, never in what they assert on screen. `page-control-errors.test` passes unchanged (spec).
- Moved logic keeps its exact behaviour, including: a slower earlier request of the same control never reports over a later one; a new capture-file start clears the previous `captureFileError`; `filter <expr>` and `capture <path>` keep the original case while routing is case-insensitive; a malformed `ring`/`autostop` sends nothing; `totalsize` goes on the wire as `totalSize`; `buffer` clamps at 10,000 and says so; the `pause`/`resume` commands don't change the header's paused state (only the header toggle does); `display clear` clears both filter and error.
- `app/page.tsx` under 300 lines.
- `lib/` must not import `components/` (SonarCloud S7788). Lint rules `react-hooks/refs` and `react-hooks/immutability`.

## Review Focus

1. **Case:** `filter host Example.com` and `capture /Users/Me/Run1.pcapng ring size 10` send the original case.
2. **Out-of-order control replies:** two `filter` commands where the first fails after the second succeeds show no error.
3. **Reset** (header and `reset`) empties connections, packets, decrypted content and findings and closes Follow Stream.
4. **Sign-in:** a token stored by another tab reloads only a signed-out, link-invalid or sign-in-failed page.
5. **Tab counts** F3, F4, F6, F7 still update live.

---

### Task 1: `useControl` and `sendIoSeries`

**Files:** Create `lib/datalayer/use-control.ts`. Modify `components/IoTab.tsx` (import `sendIoSeries` from it). Test `lib/__tests__/datalayer-control.test.tsx`; move the `sendIoSeries` test there from `overview-tabs.test.tsx`.

**Interfaces:** `useControl(): Control`, stable across renders (`useMemo` on the layer), where `Control = { sendPauseResume(type: 'pause' | 'resume'): Promise<boolean>; sendGeoIp(action: 'enable' | 'disable' | 'clear'): Promise<void>; postControl(label: string, message: Record<string, unknown>): Promise<void>; sendCaptureFilter(filter: string): void; sendSnaplen(bytes: number): void; sendStartCaptureFile(path: string, ring?: CaptureOption, autostop?: CaptureOption): void; sendStopCaptureFile(): void; sendListInterfaces(): void; sendSetInterface(name: string): void }` and `CaptureOption = { mode: string; threshold: number }`. `export async function sendIoSeries(message: SetIoSeriesMessage): Promise<boolean>`; `SetIoSeriesMessage` moves to `lib/io-graph.ts`, re-exported from `IoGraphView` (same pattern as `timed`).

- [ ] Tests (`renderHook` under `DataLayerContext.Provider`, `fetch` stubbed):
  - `postControl('Capture filter', …)` with HTTP 502 sets `controlError` to "Capture filter request failed (HTTP 502)."
  - Two `postControl('Capture filter', …)`: the first resolves 502 after the second resolves 200; `controlError` stays null.
  - `sendStartCaptureFile` clears an existing `captureFileError`.
  - `sendPauseResume('pause')` resolves `false` and sets "Capture control request failed." when `fetch` rejects.
  - `sendIoSeries` posts to `/api/control` and resolves `false` when `fetch` rejects (moved).
- [ ] Run; expect FAIL. Implement. Run; expect PASS. Commit.

### Task 2: `parseCommand`

**Files:** Create `lib/command-bar.ts`. Test `lib/__tests__/command-bar-parse.test.ts`.

**Interfaces:** `parseCommand(cmdStr: string): Command | null`. `Command` is a union keyed by `kind`: `tab` (`tab`), `layer` (`num: OSILayerNumber`), `theme` (`theme: TerminalTheme`), `pause`, `resume`, `reset`, `geoip` (`action`), `install`, `enrich` (`action: EnrichmentAction`), `display` (`expression: string`, `'clear'` → `{ kind: 'display-clear' }`), `capture-filter` (`filter`, `''` for `filter clear`), `snaplen` (`bytes`, 65535 for `full`), `iface-list`, `iface` (`name`), `capture-stop`, `capture-start` (`path`, `ring?`, `autostop?`, `totalsize` already mapped to `totalSize`), `buffer` (`target: 'packets' | 'connections' | 'decrypted'`, `n`). Every rule copies the page's `handleExecuteCommand` branch for it, in the same order.

- [ ] Tests:
  - `filter host Example.com` → `{ kind: 'capture-filter', filter: 'host Example.com' }`; `filter clear` → filter `''`.
  - `capture /Users/Me/Run1.pcapng RING size 10 autostop totalsize 5` → path with its case, ring `{ mode: 'size', threshold: 10 }`, autostop mode `totalSize`.
  - `capture /x ring size 0` → `null`.
  - `layer 8` → `null`; `layer 4` → `{ kind: 'layer', num: 4 }`; `theme nope` → `null`.
  - `enrich background on` → `enable_background`; `snaplen full` → 65535; `buffer packets 0` → `null`; `display clear` → `display-clear`; `frobnicate` → `null`.
- [ ] Run; expect FAIL. Implement. Run; expect PASS. Commit.

### Task 3: Small hooks, `clearLiveBuffers` and the `packets` retain

**Files:** Create `lib/use-display-filter.ts`, `lib/datalayer/use-sign-in.ts`. Modify `lib/datalayer/hooks.ts` (`useStaleTimer`), `lib/datalayer/store.ts` (`clearLiveBuffers`), `lib/datalayer/use-packet-nav.ts` (retain). Test `lib/__tests__/datalayer-page-hooks.test.tsx`.

**Interfaces:**
- `useDisplayFilter(): { displayFilter: { expression: string; predicate: CompiledDisplayFilter } | null; displayFilterError: string | null; applyDisplayFilter(expression: string): void; clearDisplayFilter(): void }`.
- `useSignInSync(): SignInState` (the page's sign-in effect and ref, moved).
- `useStaleTimer(): void` (the page's stale effect, moved).
- `DataLayer.clearLiveBuffers(): void`.

- [ ] Tests:
  - `applyDisplayFilter('tcp.port ==')` sets an error starting "Display filter error:"; a valid one sets the filter and clears the error; `clearDisplayFilter` clears both.
  - `clearLiveBuffers` empties `connections`, `packets`, `decryptedSegments`, `findings` and leaves `endpoints`.
  - `usePacketNav` mounted alone keeps `packets` retained (`layer` refcount via a mounted hook: after unmounting every other reader, `packets` keeps its value past the grace period with fake timers, using a layer without `retainAll`).
  - `useStaleTimer`: with `lastCompleteTickAt` set, `stale` becomes true after `STALE_AFTER_MS + 1` (fake timers).
- [ ] Run; expect FAIL. Implement. Run; expect PASS. Commit.

### Task 4: `useCommands`

**Files:** Create `lib/datalayer/use-commands.ts`. Test `lib/__tests__/datalayer-commands.test.tsx`.

**Interfaces:** `useCommands(ui: CommandUi): (cmdStr: string) => void`, with `CommandUi = { setActiveTab(tab: AppTab): void; selectLayer(num: OSILayerNumber): void; setTheme(theme: TerminalTheme): void; openInstall(): void; reset(): void; applyDisplayFilter(expression: string): void; clearDisplayFilter(): void }`. `AppTab` (the page's tab union) moves to `lib/types.ts`. Uses `useControl`, `useDataLayer` and `layer.enrichment.control` (not `useEnrichment`, so commands don't subscribe to enrichment state).

- [ ] Tests:
  - `layer 4` calls `selectLayer(4)` and `setActiveTab('layer')`.
  - `filter host Example.com` POSTs `{ type: 'set_capture_filter', filter: 'host Example.com' }`.
  - `buffer packets 20000` sets `controlError` "buffer packets: limited to 10,000."
  - `reset` calls `ui.reset`; `pause` POSTs `{ type: 'pause' }`.
- [ ] Run; expect FAIL. Implement. Run; expect PASS. Commit.

### Task 5: `TabBar`, `AppHeader`, `EnrichmentDisclosure`

**Files:** Create `components/TabBar.tsx`, `components/AppHeader.tsx`, `components/EnrichmentDisclosure.tsx`. Test `lib/__tests__/page-chrome.test.tsx`.

**Interfaces:**
- `TabBar({ theme, activeTab, selectedLayerNum, onSelect }: { theme: ThemeConfig; activeTab: AppTab; selectedLayerNum: OSILayerNumber; onSelect: (tab: AppTab) => void })`. Markup moved unchanged; counts from `connections`, `endpoints`, `packets`, `findings`.
- `AppHeader({ theme, onSelectTheme, isPaused, onTogglePause, onReset, crtEnabled, onToggleCrt, onOpenInstall })`: renders `HeaderBar` with `stats`, `captureConfig`, `captureFileStatus`, `availableInterfaces` from the layer and `sendListInterfaces`/`sendSetInterface` from `useControl`.
- `EnrichmentDisclosure()`: the disclosure banner, from `useEnrichment`.

- [ ] Tests:
  - TabBar: F4 reads "F4: LIVE PCAP (0)", then "(2)" after two packets are set; F7 shows `–` before the first rollup; clicking F6 calls `onSelect('findings')`.
  - EnrichmentDisclosure: hidden with no disclosure; after `layer.enrichment.control('enable')` (fetch 200) shows the text; "Dismiss disclosure" hides it.
  - AppHeader: shows the hostname from `stats`.
- [ ] Run; expect FAIL. Implement. Run; expect PASS. Commit.

### Task 6: The page

**Files:** Modify `app/page.tsx`.

- [ ] Use `useSignInSync`, `useStaleTimer`, `useDisplayFilter`, `useCommands`, `TabBar`, `AppHeader`, `EnrichmentDisclosure`. Reset = `layer.clearLiveBuffers(); closeFollow();`. The header toggle uses `useControl().sendPauseResume` with today's `pausePending` guard. Remove everything the page no longer reads.
- [ ] `wc -l app/page.tsx` under 300. Run the 18 page tests; expect PASS. Commit.

### Task 7: Memory measurement, docs, verification

- [ ] Memory: run `datalayer-memory.test.ts` again (the tabs read the same `DataLayer` and keep no copies, so the layer is what holds memory); record retained counts and heap numbers.
- [ ] `docs/architecture.md` §3: the data layer (`lib/datalayer/`: feed, slices, hooks, controllers) and per-tab components replace "the page is the entire application" and "no separate client-side data-fetching layer". `CLAUDE.md` and `AGENTS.md` Project Map: "`lib/datalayer/` holds client state; `app/page.tsx` lays out the tabs".
- [ ] `npx vitest run` (only the 5 known failures), `tsc --noEmit`, `npm run lint`; Playwright production default, relay-auth, dashboards; `git checkout -- AGENTS.md next-env.d.ts` after Playwright (then re-check the intended AGENTS.md edit is still there); docs sync, catalog, bind grep, `lib/` component-import grep.
- [ ] `.ai/TEST_STATUS.md` stage 6 entry with the memory numbers and the page's line count. Commit.
