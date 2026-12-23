# Client Data Layer, Stage 5 (Overview Group) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The Dashboard, Layer inspector, IO graph and Findings tabs and the capture status banners get their data from the data layer, not from `app/page.tsx`.

**Architecture:**
- `components/DashboardTab.tsx` reads `liveLayers` (merged with `mergeLayerStats`), `stats`, `historyRx`, `historyTx` and the stale marker, and renders `DashboardView` with its existing props.
- `components/LayerTab.tsx` reads `liveLayers` and renders `LayerDetailView` for the selected layer. The selected layer number stays page state (the F2 label and the Dashboard and Topology tabs set it), so the tab takes it as a prop.
- `components/IoTab.tsx` reads `io`, `ioStatus` and `agentConnected` and renders `IoGraphView`. The `set_io_series` sender moves from the page into this file unchanged. Opening a drill switches tabs, so the tab takes `onDrill`.
- `components/FindingsTab.tsx` reads `findings` and renders `FindingsPanel`; navigating switches tabs, so it takes `onNavigate`.
- `components/StatusBanners.tsx` renders, in today's order, the mode banner (disconnected / replaying), capture degraded, delivery loss, decrypting, and the four dismissible error banners (capture config, interface, capture file, control). It reads its slices and clears an error by setting its slice to `null`.
- `SignInNotice` (before the banners) and the enrichment disclosure (after them) stay in the page: the disclosure comes from `useEnrichment`, which the command bar still needs until stage 6.
- None of the views changes, so their component test files don't either.

**Tech Stack:** TypeScript, React 19, vitest + jsdom, Playwright.

**Spec:** `docs/superpowers/specs/2026-12-22-client-data-layer-design.md` (approved 2026-12-22), stage 5. Stages 1–4 are merged (#435–#438).

## Global Constraints

- No flag, no dependency, no wire change, no visible change.
- The 18 page tests and the Playwright suites (default, relay-auth, dashboards) pass. Tests change only where a prop moved to a hook, never in what they assert on screen.
- Moved logic keeps its exact behaviour: the three-state mode banner (disconnected wins over a stale replay mode, JAM-133); the degraded banner's three counters (issue #61); the delivery-loss text (KAN-314); the decrypting count by connection (Tier B, "never silent"); dismiss-don't-auto-clear for the error banners (issues #68, #69); `set_io_series` resolves `false` on a refused or failed POST (JAM-18).
- The IO graph keeps its once-per-frame re-render (`e2e/io-graph.spec.ts` budget).
- `lib/` must not import `components/` (SonarCloud S7788).
- Lint rules `react-hooks/refs` and `react-hooks/immutability`.

## Review Focus

1. **Banner order** stays SignInNotice, mode, degraded, delivery loss, decrypting, capture config, interface, capture file, control, disclosure.
2. **A disconnect while replaying** shows "capture agent not connected", not the replay banner.
3. **Dismissing an error banner** clears only that banner, and a later `capture_config` doesn't bring it back.
4. **The IO graph** still updates within one frame of new buckets and an interval click opens the drill in Packets.
5. **A finding's frame link** opens Packets; a flow link opens Sockets.

---

### Task 1: `DashboardTab` and `LayerTab`

**Files:** Create `components/DashboardTab.tsx`, `components/LayerTab.tsx`. Test `lib/__tests__/overview-tabs.test.tsx`.

**Interfaces:**
- `DashboardTab({ theme, onSelectLayer }: { theme: ThemeConfig; onSelectLayer: (num: OSILayerNumber) => void })`.
- `LayerTab({ theme, selectedLayerNum, onBack, onSelectLayer }: { theme: ThemeConfig; selectedLayerNum: OSILayerNumber; onBack: () => void; onSelectLayer: (num: OSILayerNumber) => void })`. Picks `layers.find(l => l.layer === selectedLayerNum) || layers[0]`, as the page does.

- [ ] Tests (render under `DataLayerContext.Provider`):
  - Dashboard: with empty bandwidth history it shows "waiting for bandwidth data"; after `historyRx`/`historyTx` get values and `stats` is set, it shows the RX figure (copy a fixture from `dashboard-view-system-stats.test.tsx`).
  - Dashboard: clicking a layer card calls `onSelectLayer` with its number.
  - Layer: `selectedLayerNum={4}` shows "Transport Layer (Layer 4)".
- [ ] Run; expect FAIL (modules missing). Implement. Run; expect PASS. Commit.

### Task 2: `IoTab` and `FindingsTab`

**Files:** Create `components/IoTab.tsx`, `components/FindingsTab.tsx`. Test `lib/__tests__/overview-tabs.test.tsx` (same file).

**Interfaces:**
- `IoTab({ theme, onDrill }: { theme: ThemeConfig; onDrill: (seriesId: string, interval: IoInterval, startMs: number) => void })`.
- `sendIoSeries(message: SetIoSeriesMessage): Promise<boolean>` exported from `components/IoTab.tsx`: the page's function, moved unchanged.
- `FindingsTab({ theme, onNavigate }: { theme: ThemeConfig; onNavigate: (target: FindingNavigateTarget) => void })`.

- [ ] Tests:
  - IO: with no `ioStatus`, the empty state `io-empty` shows "No IO graph series configured".
  - IO: `sendIoSeries` POSTs the message to `/api/control` and resolves `false` when `fetch` rejects (stub `fetch`).
  - Findings: an empty slice shows "no findings"; after setting one finding with a `frameId`, clicking its row calls `onNavigate` with `{ kind: 'frame', ... }` (match what `findings-panel.test.tsx` asserts).
- [ ] Run; expect FAIL. Implement. Run; expect PASS. Commit.

### Task 3: `StatusBanners`

**Files:** Create `components/StatusBanners.tsx`. Test `lib/__tests__/status-banners.test.tsx`.

**Interfaces:** `StatusBanners()` with no props. Reads `agentConnected`, `agentMode`, `captureStats` (with `captureDegraded` from `lib/datalayer/hooks`), `deliveryLoss`, `decryptedSegments`, `captureConfigError`, `interfaceError`, `captureFileError`, `controlError`. The markup, text and comments move from the page unchanged.

- [ ] Tests:
  - Disconnected (default slices) shows "capture agent not connected"; connected with `agentMode` replay shows "replaying" and the source; disconnected with replay mode shows only the not-connected banner.
  - Two decrypted segments on one connection show "Decrypting traffic for: 1 connection(s)".
  - With `captureConfigError` and `controlError` set, clicking "Dismiss capture config error" removes that banner and the control error stays.
- [ ] Run; expect FAIL. Implement. Run; expect PASS. Commit.

### Task 4: The page

**Files:** Modify `app/page.tsx`.

- [ ] Replace the banner block from the mode banner through the control error with `<StatusBanners />`; the Dashboard, Layer, IO and Findings blocks with the four tabs (handlers as today: choosing a layer sets it and opens the Layer tab; back opens the Dashboard; a finding opens Packets for a frame, Sockets otherwise).
- [ ] Remove what the page no longer reads: `ioStatus`, `io`, `agentMode`, `captureStats`, `captureDegraded`, `historyRx`, `historyTx`, `deliveryLoss`, `decryptedSegments` (keep `setDecryptedSegments` for Reset), `captureConfigError`, `setCaptureConfigError`, `interfaceError`, `setInterfaceError`, `captureFileError`, `controlError`, `staleSince`, `layers`, `liveLayers`, `activeLayer`, `isDecrypting`, `bannerState`, `sendIoSeries`, and imports left unused. Keep whatever the command bar, header, F-key counts and Reset still use (`setCaptureFileError`, `setControlError`, `stats`, `findings`, `agentConnected`).
- [ ] Run the 18 page tests (`npx vitest run lib/__tests__/page-*.test.tsx lib/__tests__/follow-stream-view.test.tsx`); expect PASS. Commit.

### Task 5: Verification and test status

- [ ] `npx vitest run` (only the 5 known `follow-replay-audit` failures), `tsc --noEmit`, `npm run lint`.
- [ ] Playwright on production builds: default, relay-auth, dashboards. `git checkout -- AGENTS.md next-env.d.ts` after.
- [ ] `check-agent-docs-sync`, `check-catalog`, the bind grep (prints nothing), `grep -rn "@/components" lib/ --include=*.ts --include=*.tsx | grep -v __tests__` (prints nothing).
- [ ] `.ai/TEST_STATUS.md`: stage 5 entry with the numbers and the page's line count. Commit.
