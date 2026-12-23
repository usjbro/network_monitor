'use client';
// KAN-422 stage 5: the capture status banners, moved from app/page.tsx
// unchanged: the three-state mode banner, capture loss, this tab's
// delivery loss, the decrypting indicator and the four dismissible error
// banners. Each reads its slice from the data layer; dismissing an error
// sets its slice to null.
import { captureDegraded as isCaptureDegraded, useDataLayer, useSlice } from '@/lib/datalayer/hooks';

export function StatusBanners() {
  const layer = useDataLayer();
  const agentConnected = useSlice('agentConnected');
  // Live/replay mode (epic #55/JAM-133) — null until the agent's first
  // agent_status tick arrives.
  const agentMode = useSlice('agentMode');
  // Capture health (issue #61) — null until the agent's first capture_stats
  // tick arrives, distinct from "zero drops so far" (a real, healthy state).
  const captureStats = useSlice('captureStats');
  const captureDegraded = isCaptureDegraded(captureStats);
  // This tab's own losses (delivery_status), shown while they keep rising.
  const deliveryLoss = useSlice('deliveryLoss');
  const decryptedSegments = useSlice('decryptedSegments');
  // One-off rejection signals (issues #68, #69 and capture-to-file): each
  // stays until dismissed, never auto-cleared by a later re-send.
  const captureConfigError = useSlice('captureConfigError');
  const setCaptureConfigError = layer.slice('captureConfigError').set;
  const interfaceError = useSlice('interfaceError');
  const setInterfaceError = layer.slice('interfaceError').set;
  const captureFileError = useSlice('captureFileError');
  const setCaptureFileError = layer.slice('captureFileError').set;
  const controlError = useSlice('controlError');
  const setControlError = layer.slice('controlError').set;

  // Persistent, always-visible indicator that Tier B (opt-in decrypted TLS
  // content) is active for at least one connection — never ambient/silent,
  // per the spec's "decrypting must always be visible" requirement. Derived
  // straight from having seen any decrypted_payload events for a still-open
  // connection, rather than a dedicated wire signal (see docs/wire-protocol.md
  // and the plan's Self-Review Notes for why: threading the wrapped
  // command string through to the browser is flagged there as a follow-up,
  // not built in this pass — this connection-count banner is the interim
  // stand-in that still satisfies "never silent").
  const decryptingConnectionIds = new Set(decryptedSegments.map((s) => s.connectionId));
  const isDecrypting = decryptingConnectionIds.size > 0;

  // Three-state mode banner (epic #55/JAM-133's UI honesty requirement: "the
  // UI must say 'replaying <file>' rather than implying live capture").
  // Order matters: disconnected (no TCP socket at all) always wins over
  // whatever mode was last known, since a disconnected agent's last-known
  // mode is stale information. 'live' renders no banner, matching the
  // pre-existing "no banner when connected" behavior exactly.
  const bannerState: 'disconnected' | 'live' | 'replaying' = !agentConnected
    ? 'disconnected'
    : agentMode?.mode === 'replay'
      ? 'replaying'
      : 'live';

  return (
    <>
      {bannerState === 'disconnected' && (
        <div className="w-full bg-red-900/40 border-b border-red-700 text-red-200 text-sm px-4 py-2">
          capture agent not connected — run <code>./capture-agent</code> in <code>capture-agent/</code> (see capture-agent/README.md)
        </div>
      )}

      {bannerState === 'replaying' && (
        <div className="w-full bg-sky-900/40 border-b border-sky-700 text-sky-200 text-sm px-4 py-2">
          replaying <code>{agentMode?.replaySource ?? 'unknown file'}</code> — not a live capture
          {agentMode?.directionAttributionUnavailable &&
            ' — direction (rx/tx) could not be determined for this file and is shown positionally, not authoritatively'}
        </div>
      )}

      {/* Capture-side loss (issue #61): kernel/driver drops or a lagging
          relay both mean data never reached this UI at all — distinct from,
          and a precondition for trusting, any connection's own loss %
          below. Shown whenever any of the three counters is nonzero;
          persistent (not dismissible) since it stays true until the
          underlying cause does. */}
      {captureDegraded && captureStats && (
        <div className="w-full bg-red-900/40 border-b border-red-700 text-red-200 text-sm px-4 py-2">
          capture degraded — {captureStats.dropped + captureStats.ifDropped} frame(s) dropped by the kernel/driver
          {captureStats.relayLaggedEvents > 0 && `, ${captureStats.relayLaggedEvents} event(s) dropped for a lagging client`}
          {captureStats.unparseableFrames > 0 && `, ${captureStats.unparseableFrames} frame(s) could not be parsed (non-IP traffic excluded)`}
          {' '}— per-connection loss figures below may under-report
        </div>
      )}

      {/* KAN-314: this tab fell behind the agent (its own delivery_status).
          The agent's capture loss is the banner above. */}
      {deliveryLoss && (
        <div role="status" className="w-full bg-amber-900/40 border-b border-amber-700 text-amber-200 text-sm px-4 py-2">
          {`this tab fell behind — ${[
            deliveryLoss.stateTicksSkipped > 0 && `${deliveryLoss.stateTicksSkipped} updates skipped; the tables show the newest complete tick`,
            deliveryLoss.streamEventsDropped > 0 && `${deliveryLoss.streamEventsDropped} live packets/findings dropped`,
          ].filter(Boolean).join('; ')}`}
        </div>
      )}

      {isDecrypting && (
        <div className="w-full bg-amber-900/40 border-b border-amber-700 text-amber-200 text-sm px-4 py-2">
          Decrypting traffic for: {decryptingConnectionIds.size} connection(s) — Tier B opt-in content visible in LIVE PCAP
        </div>
      )}

      {/* A rejected `filter`/`snaplen` command bar action (issue #68) —
          dismissible rather than auto-cleared, since a later capture_config
          re-send carries the same (unchanged, still rejected) config and
          isn't itself evidence the operator has fixed it. */}
      {captureConfigError && (
        <div className="w-full bg-red-900/40 border-b border-red-700 text-red-200 text-sm px-4 py-2 flex items-start justify-between gap-3">
          <span>capture config rejected — {captureConfigError}</span>
          <button
            onClick={() => setCaptureConfigError(null)}
            className="shrink-0 text-red-200 hover:text-white font-bold"
            aria-label="Dismiss capture config error"
          >
            [CLOSE]
          </button>
        </div>
      )}

      {/* A rejected `iface <name>` switch (issue #69) — dismissible, same
          reasoning as the capture-config error above. Cleared automatically
          on a successful switch (interface_changed), unlike that one,
          since interface_changed only ever fires on success — real
          evidence the rejection was resolved. */}
      {interfaceError && (
        <div className="w-full bg-red-900/40 border-b border-red-700 text-red-200 text-sm px-4 py-2 flex items-start justify-between gap-3">
          <span>interface switch rejected — {interfaceError}</span>
          <button
            onClick={() => setInterfaceError(null)}
            className="shrink-0 text-red-200 hover:text-white font-bold"
            aria-label="Dismiss interface error"
          >
            [CLOSE]
          </button>
        </div>
      )}

      {captureFileError && (
        <div className="w-full bg-red-900/40 border-b border-red-700 text-red-200 text-sm px-4 py-2 flex items-start justify-between gap-3">
          <span>capture file rejected — {captureFileError}</span>
          <button
            onClick={() => setCaptureFileError(null)}
            className="shrink-0 text-red-200 hover:text-white font-bold"
            aria-label="Dismiss capture file error"
          >
            [CLOSE]
          </button>
        </div>
      )}

      {controlError && (
        <div className="w-full bg-red-900/40 border-b border-red-700 text-red-200 text-sm px-4 py-2 flex items-start justify-between gap-3">
          <span>{controlError}</span>
          <button
            onClick={() => setControlError(null)}
            className="shrink-0 text-red-200 hover:text-white font-bold"
            aria-label="Dismiss control error"
          >
            [CLOSE]
          </button>
        </div>
      )}
    </>
  );
}
