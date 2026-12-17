import { NextRequest, NextResponse } from 'next/server';
import { AgentClient } from '@/lib/agent-client';
import { rejectIfCrossSite } from '@/lib/same-origin';
import { checkRelayCaller, rejectUnlessRelayCaller } from '@/lib/relay-auth/guard';
import {
  SCAN_METHODS,
  SECURITY_FINDING_STATES,
  type MeasurementControl,
  type ScanControl,
  type ScanMethod,
  type ScanRequestedBy,
  type SecurityControl,
  type SecurityFindingState,
} from '@/lib/types';

declare global {
  var __agentClient: AgentClient | undefined;
}

// Matches capture-agent/src/main.rs's MAX_CAPTURE_FILTER_LEN/
// MAX_INTERFACE_NAME_LEN — the agent is the authoritative enforcer (issues
// #68/#69's security considerations target it, the privileged process),
// but rejecting an oversized value here too means a bogus/hostile request
// never even reaches the agent process's control channel.
const MAX_CAPTURE_FILTER_LEN = 1024;
const MAX_INTERFACE_NAME_LEN = 256;
// Same rationale as the two above, for `start_capture_file`'s path. The
// agent's `validate_capture_file_path` is the authoritative check (it's the
// one that knows its own working directory and the `.data/` rule); this is
// only the cheap "obviously not a path" rejection so a hostile request
// never reaches the agent's control channel. 4096 is Linux's PATH_MAX and
// comfortably above macOS's 1024.
const MAX_CAPTURE_FILE_PATH_LEN = 4096;

// `ring.mode`/`autostop.mode` as documented in docs/wire-protocol.md's
// start_capture_file section. Mirrored here (rather than passed through as
// free-form strings) for the same reason as the lengths above — the agent
// re-validates and rejects via `capture_file_error` regardless.
const RING_MODES = ['size', 'duration', 'count'];
const AUTOSTOP_MODES = ['duration', 'totalSize'];

// Shared shape of `start_capture_file`'s two optional {mode, threshold}
// sub-objects. Absent is valid (a plain, non-rotating capture); present but
// malformed is not.
function isValidModeThreshold(value: unknown, allowedModes: string[]): boolean {
  if (value === undefined) return true;
  if (typeof value !== 'object' || value === null) return false;
  const { mode, threshold } = value as { mode?: unknown; threshold?: unknown };
  if (typeof mode !== 'string' || !allowedModes.includes(mode)) return false;
  return typeof threshold === 'number' && Number.isInteger(threshold) && threshold > 0;
}

// JAM-18 IO graph series (docs/wire-protocol.md "set_io_series"). Not
// exported: a Next.js route module may only export route handlers. These
// bounds mirror the agent's own (capture-agent/src/io_series.rs), which
// re-validates everything; the display-filter source limit is 2048 UTF-16
// code units (JS string length), unlike BPF's MAX_CAPTURE_FILTER_LEN.
const MAX_IO_SERIES = 8;
const MAX_IO_SERIES_FILTER_LEN = 2048;
const IO_SERIES_ID = /^[a-z0-9-]{1,32}$/;
const HEX_TOKEN = /^[0-9a-f]{8,32}$/i;
// Task 5 aggregates (spec D10): the agent checks the field is a uint.
const IO_AGGREGATE_FNS = ['sum', 'min', 'max', 'avg'];
const IO_AGGREGATE_FIELD = /^[A-Za-z0-9_.]{1,64}$/;

type SetIoSeries = {
  type: 'set_io_series';
  baseEpoch: string;
  baseRevision: number;
  requestId: string;
  series: { id: string; filter: string; aggregate?: { fn: string; field: string } }[];
};

function validateSetIoSeries(body: Record<string, unknown>): SetIoSeries | null {
  const { baseEpoch, baseRevision, requestId, series } = body;
  if (typeof baseEpoch !== 'string' || !HEX_TOKEN.test(baseEpoch)) return null;
  if (typeof requestId !== 'string' || !HEX_TOKEN.test(requestId)) return null;
  if (typeof baseRevision !== 'number' || !Number.isInteger(baseRevision) || baseRevision < 0 || baseRevision > 0xffffffff) return null;
  if (!Array.isArray(series) || series.length > MAX_IO_SERIES) return null;
  const ids = new Set<string>();
  const clean: SetIoSeries['series'] = [];
  for (const entry of series) {
    if (typeof entry !== 'object' || entry === null) return null;
    const { id, filter, aggregate } = entry as Record<string, unknown>;
    if (typeof id !== 'string' || !IO_SERIES_ID.test(id) || ids.has(id)) return null;
    if (typeof filter !== 'string' || filter.length > MAX_IO_SERIES_FILTER_LEN) return null;
    ids.add(id);
    if (aggregate === undefined) {
      clean.push({ id, filter });
      continue;
    }
    if (typeof aggregate !== 'object' || aggregate === null) return null;
    const { fn, field } = aggregate as Record<string, unknown>;
    if (typeof fn !== 'string' || !IO_AGGREGATE_FNS.includes(fn)) return null;
    if (typeof field !== 'string' || !IO_AGGREGATE_FIELD.test(field)) return null;
    clean.push({ id, filter, aggregate: { fn, field } });
  }
  return { type: 'set_io_series', baseEpoch, baseRevision, requestId, series: clean };
}

// KAN-226 measurement controls (docs/wire-protocol.md "Measurement
// controls"). The agent re-checks everything that matters (kind, target,
// clientRef, deadline clamp, limit clamp); these bounds only keep
// obviously-wrong or oversized input off its control channel. Forwarded
// messages are rebuilt from validated fields, never the raw body.
const MEASUREMENT_TYPES = ['start_measurement', 'cancel_measurement', 'list_measurements', 'get_measurement'];
const MEASUREMENT_KIND = /^[a-z0-9_]{1,32}$/;
const MEASUREMENT_ID = /^ms-\d{1,20}-\d{1,20}$/;
const MAX_MEASUREMENT_TARGET_LEN = 64;
const MAX_MEASUREMENT_PARAMS_BYTES = 1024;
const MAX_MEASUREMENT_CLIENT_REF_BYTES = 64;
const MAX_U32 = 0xffffffff;

function isCount(value: unknown, min: number, max: number): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= min && value <= max;
}

function utf8Length(text: string): number {
  return new TextEncoder().encode(text).length;
}

function validateMeasurementControl(body: Record<string, unknown>): MeasurementControl | null {
  switch (body.type) {
    case 'start_measurement': {
      const { kind, target, params, deadlineMs, clientRef } = body;
      if (typeof kind !== 'string' || !MEASUREMENT_KIND.test(kind)) return null;
      if (typeof target !== 'string' || target.length === 0 || target.length > MAX_MEASUREMENT_TARGET_LEN) return null;
      const message: Extract<MeasurementControl, { type: 'start_measurement' }> = { type: 'start_measurement', kind, target };
      if (params !== undefined) {
        if (typeof params !== 'object' || params === null || Array.isArray(params)) return null;
        if (utf8Length(JSON.stringify(params)) > MAX_MEASUREMENT_PARAMS_BYTES) return null;
        message.params = params as Record<string, unknown>;
      }
      if (deadlineMs !== undefined) {
        if (!isCount(deadlineMs, 1, Number.MAX_SAFE_INTEGER)) return null;
        message.deadlineMs = deadlineMs;
      }
      if (clientRef !== undefined) {
        if (typeof clientRef !== 'string' || utf8Length(clientRef) > MAX_MEASUREMENT_CLIENT_REF_BYTES) return null;
        message.clientRef = clientRef;
      }
      return message;
    }
    case 'cancel_measurement':
    case 'get_measurement':
      if (typeof body.id !== 'string' || !MEASUREMENT_ID.test(body.id)) return null;
      return { type: body.type, id: body.id };
    case 'list_measurements': {
      const message: Extract<MeasurementControl, { type: 'list_measurements' }> = { type: 'list_measurements' };
      if (body.since !== undefined) {
        if (!isCount(body.since, 0, Number.MAX_SAFE_INTEGER)) return null;
        message.since = body.since;
      }
      if (body.limit !== undefined) {
        if (!isCount(body.limit, 0, MAX_U32)) return null;
        message.limit = body.limit;
      }
      return message;
    }
    default:
      return null;
  }
}

// KAN-402 scan controls (docs/wire-protocol.md "Scan controls"). The agent
// checks everything against its policy file; these bounds only keep
// malformed or oversized input off its control channel. Names are any
// policy-defined string, so they are bounded, not pattern-matched.
const SCAN_TYPES = ['start_scan', 'cancel_scan', 'reload_scan_policy', 'list_scan_jobs', 'get_scan_job'];
const SCAN_JOB_ID = /^sj-\d{1,20}-\d{1,20}$/;
const MAX_SCAN_NAME_BYTES = 64;
const MAX_SCAN_TARGETS = 256;
const MAX_SCAN_TARGET_BYTES = 255;
const SCAN_TICKET = /^[\x20-\x7e]{0,128}$/;
const MAX_SCAN_CLIENT_REF_BYTES = 64;
const MAX_MTLS_SUBJECT_BYTES = 512;
const CONTROL_CHAR = /[\u0000-\u001f\u007f-\u009f]/;

function isBoundedText(value: unknown, maxBytes: number): value is string {
  return typeof value === 'string' && value.length > 0 && utf8Length(value) <= maxBytes && !CONTROL_CHAR.test(value);
}

/** The scan control to forward, rebuilt from validated fields, or null. */
function validateScanControl(body: Record<string, unknown>, requestedBy: ScanRequestedBy): ScanControl | null {
  switch (body.type) {
    case 'start_scan': {
      const { method, scope, targets, portSet, profile, ticket, clientRef } = body;
      if (typeof method !== 'string' || !(SCAN_METHODS as readonly string[]).includes(method)) return null;
      if (!isBoundedText(scope, MAX_SCAN_NAME_BYTES) || !isBoundedText(portSet, MAX_SCAN_NAME_BYTES)) return null;
      if (!Array.isArray(targets) || targets.length > MAX_SCAN_TARGETS) return null;
      if (!targets.every((t) => isBoundedText(t, MAX_SCAN_TARGET_BYTES))) return null;
      const message: Extract<ScanControl, { type: 'start_scan' }> = {
        type: 'start_scan',
        method: method as ScanMethod,
        scope,
        targets: targets as string[],
        portSet,
        requestedBy,
      };
      if (profile !== undefined) {
        if (!isBoundedText(profile, MAX_SCAN_NAME_BYTES)) return null;
        message.profile = profile;
      }
      if (ticket !== undefined) {
        if (typeof ticket !== 'string' || !SCAN_TICKET.test(ticket)) return null;
        message.ticket = ticket;
      }
      if (clientRef !== undefined) {
        // May be empty (an opaque value, as for measurements); never a
        // control character, since every tab receives it in scan_job.
        if (typeof clientRef !== 'string' || utf8Length(clientRef) > MAX_SCAN_CLIENT_REF_BYTES) return null;
        if (CONTROL_CHAR.test(clientRef)) return null;
        message.clientRef = clientRef;
      }
      return message;
    }
    case 'cancel_scan':
    case 'get_scan_job':
      if (typeof body.id !== 'string' || !SCAN_JOB_ID.test(body.id)) return null;
      return { type: body.type, id: body.id };
    case 'reload_scan_policy':
      return { type: 'reload_scan_policy' };
    case 'list_scan_jobs': {
      // KAN-403: bounded as list_measurements; the agent clamps limit to 100.
      const message: Extract<ScanControl, { type: 'list_scan_jobs' }> = { type: 'list_scan_jobs' };
      if (body.since !== undefined) {
        if (!isCount(body.since, 0, Number.MAX_SAFE_INTEGER)) return null;
        message.since = body.since;
      }
      if (body.limit !== undefined) {
        if (!isCount(body.limit, 0, MAX_U32)) return null;
        message.limit = body.limit;
      }
      return message;
    }
    default:
      return null;
  }
}

// KAN-414 security finding controls (docs/wire-protocol.md "Security
// findings"). The agent checks the id against its findings; these bounds
// keep malformed input off its control channel.
const SECURITY_TYPES = ['ack_security_finding', 'resolve_security_finding', 'list_security_findings', 'get_security_finding'];
const SECURITY_FINDING_ID = /^sf-\d{1,20}-\d{1,20}$/;

/** The security control to forward, rebuilt from validated fields, or null. */
function validateSecurityControl(body: Record<string, unknown>, requestedBy: ScanRequestedBy): SecurityControl | null {
  switch (body.type) {
    case 'ack_security_finding':
    case 'resolve_security_finding':
      if (typeof body.id !== 'string' || !SECURITY_FINDING_ID.test(body.id)) return null;
      return { type: body.type, id: body.id, requestedBy };
    case 'get_security_finding':
      if (typeof body.id !== 'string' || !SECURITY_FINDING_ID.test(body.id)) return null;
      return { type: 'get_security_finding', id: body.id };
    case 'list_security_findings': {
      const message: Extract<SecurityControl, { type: 'list_security_findings' }> = { type: 'list_security_findings' };
      if (body.since !== undefined) {
        if (!isCount(body.since, 0, Number.MAX_SAFE_INTEGER)) return null;
        message.since = body.since;
      }
      if (body.limit !== undefined) {
        if (!isCount(body.limit, 0, MAX_U32)) return null;
        message.limit = body.limit;
      }
      if (body.state !== undefined) {
        if (typeof body.state !== 'string' || !(SECURITY_FINDING_STATES as readonly string[]).includes(body.state)) return null;
        message.state = body.state as SecurityFindingState;
      }
      return message;
    }
    default:
      return null;
  }
}

/**
 * Who is asking, for the agent's audit log. The certificate subject is read
 * only from a request that carried Caddy's proxy secret; Caddy overwrites
 * any X-Mtls-Subject the client sent (deploy/Caddyfile). `null` means a
 * malformed subject.
 */
function scanRequester(request: NextRequest, via: 'relay-token' | 'session' | 'proxy'): ScanRequestedBy | null {
  if (via !== 'proxy') return { via };
  const subject = request.headers.get('x-mtls-subject');
  if (subject === null || subject === '') return { via };
  if (!isBoundedText(subject, MAX_MTLS_SUBJECT_BYTES)) return null;
  return { via, subject };
}

export async function POST(request: NextRequest) {
  // KAN-105: caller authentication first, before any body, agent or stream.
  const denied = rejectUnlessRelayCaller(request);
  if (denied) return denied;
  // Cross-site rejection next, before the body is even parsed: a page the
  // operator visits must not drive this route through the operator's own
  // browser (JAM-151). With RELAY_CALLER_AUTH off it is the only check;
  // with it on, a second layer behind the caller guard above.
  const crossSite = rejectIfCrossSite(request);
  if (crossSite) return crossSite;

  const body = await request.json();
  const allowedTypes = [
    'pause',
    'resume',
    'register_decrypt_eligible',
    'unregister_decrypt_eligible',
    'set_capture_filter',
    'set_snaplen',
    'list_interfaces',
    'set_interface',
    'start_capture_file',
    'stop_capture_file',
    'set_io_series',
    ...MEASUREMENT_TYPES,
    ...SCAN_TYPES,
    ...SECURITY_TYPES,
  ];
  if (!allowedTypes.includes(body.type)) {
    return NextResponse.json({ error: 'invalid control message type' }, { status: 400 });
  }
  if (body.type === 'set_capture_filter') {
    if (typeof body.filter !== 'string' || body.filter.length > MAX_CAPTURE_FILTER_LEN) {
      return NextResponse.json({ error: 'invalid capture filter' }, { status: 400 });
    }
  }
  if (body.type === 'set_snaplen') {
    if (typeof body.bytes !== 'number' || !Number.isInteger(body.bytes) || body.bytes <= 0) {
      return NextResponse.json({ error: 'invalid snap length' }, { status: 400 });
    }
  }
  if (body.type === 'set_interface') {
    if (typeof body.name !== 'string' || body.name.length === 0 || body.name.length > MAX_INTERFACE_NAME_LEN) {
      return NextResponse.json({ error: 'invalid interface name' }, { status: 400 });
    }
  }
  if (body.type === 'start_capture_file') {
    if (
      typeof body.path !== 'string' ||
      body.path.trim().length === 0 ||
      body.path.length > MAX_CAPTURE_FILE_PATH_LEN
    ) {
      return NextResponse.json({ error: 'invalid capture file path' }, { status: 400 });
    }
    if (!isValidModeThreshold(body.ring, RING_MODES)) {
      return NextResponse.json({ error: 'invalid ring configuration' }, { status: 400 });
    }
    if (!isValidModeThreshold(body.autostop, AUTOSTOP_MODES)) {
      return NextResponse.json({ error: 'invalid autostop configuration' }, { status: 400 });
    }
  }
  if (SCAN_TYPES.includes(body.type)) {
    // KAN-402: scanning needs caller authentication, whatever the agent says.
    const caller = checkRelayCaller(request.headers);
    if (!caller.ok || caller.via === 'disabled') {
      return NextResponse.json({ error: 'scanning requires RELAY_CALLER_AUTH=1' }, { status: 403 });
    }
    const requestedBy = scanRequester(request, caller.via);
    const message = requestedBy && validateScanControl(body, requestedBy);
    if (!message) {
      return NextResponse.json({ error: 'invalid scan control' }, { status: 400 });
    }
    if (!global.__agentClient) {
      return NextResponse.json({ error: 'agent not connected' }, { status: 503 });
    }
    global.__agentClient.sendControl(message);
    return NextResponse.json({ ok: true });
  }
  if (SECURITY_TYPES.includes(body.type)) {
    // KAN-414: as scan controls, security controls need caller
    // authentication, and ack/resolve carry who asked.
    const caller = checkRelayCaller(request.headers);
    if (!caller.ok || caller.via === 'disabled') {
      return NextResponse.json({ error: 'security findings require RELAY_CALLER_AUTH=1' }, { status: 403 });
    }
    const requestedBy = scanRequester(request, caller.via);
    const message = requestedBy && validateSecurityControl(body, requestedBy);
    if (!message) {
      return NextResponse.json({ error: 'invalid security control' }, { status: 400 });
    }
    if (!global.__agentClient) {
      return NextResponse.json({ error: 'agent not connected' }, { status: 503 });
    }
    global.__agentClient.sendControl(message);
    return NextResponse.json({ ok: true });
  }
  if (MEASUREMENT_TYPES.includes(body.type)) {
    const message = validateMeasurementControl(body);
    if (!message) {
      return NextResponse.json({ error: 'invalid measurement control' }, { status: 400 });
    }
    if (!global.__agentClient) {
      return NextResponse.json({ error: 'agent not connected' }, { status: 503 });
    }
    global.__agentClient.sendControl(message);
    return NextResponse.json({ ok: true });
  }
  if (body.type === 'set_io_series') {
    const message = validateSetIoSeries(body);
    if (!message) {
      return NextResponse.json({ error: 'invalid IO graph series' }, { status: 400 });
    }
    if (!global.__agentClient) {
      return NextResponse.json({ error: 'agent not connected' }, { status: 503 });
    }
    // Forward only the validated fields, rebuilt, never the raw body.
    global.__agentClient.sendControl(message);
    return NextResponse.json({ ok: true });
  }
  // `stop_capture_file` carries no fields at all — nothing to validate; the
  // agent treats a stop with no capture active as an idempotent no-op.
  if (!global.__agentClient) {
    return NextResponse.json({ error: 'agent not connected' }, { status: 503 });
  }
  global.__agentClient.sendControl(body);
  return NextResponse.json({ ok: true });
}
