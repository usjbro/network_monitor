// KAN-422: every slice the data layer holds, named after the main page state
// it replaces, with the same types and initial values (app/page.tsx before
// KAN-422).
import type { DeliveryLoss } from '@/lib/agent-mapping';
import type {
  AgentStatus,
  CaptureConfig,
  CaptureFileFinalized,
  CaptureFileStatus,
  CaptureStats,
  Conversation,
  DecryptedPayloadSegment,
  Endpoint,
  Finding,
  IoSeriesStatus,
  NetworkConnection,
  NetworkInterface,
  OSILayerInfo,
  OSILayerNumber,
  PacketFrame,
  ProtocolNode,
  RollupState,
  ServiceTimeSummary,
  SystemStats,
  TracerouteHop,
} from '@/lib/types';
import type { SignInState } from '@/lib/relay-session';
import { createHistory } from '@/lib/io-graph';

export interface BufferLimits {
  packets: number;
  decrypted: number;
  connections: number;
}

/** The IO history is mutated in place; its snapshot changes with its version (JAM-18 D8). */
export interface IoSnapshot {
  history: ReturnType<typeof createHistory>;
  version: number;
}

export interface SliceValues {
  // live data
  connections: NetworkConnection[];
  packets: PacketFrame[];
  decryptedSegments: DecryptedPayloadSegment[];
  findings: Finding[];
  historyRx: (number | null)[];
  historyTx: (number | null)[];
  liveLayers: Record<OSILayerNumber, Partial<OSILayerInfo>>;
  protocolHierarchy: ProtocolNode | null;
  endpoints: RollupState<Endpoint>;
  conversations: RollupState<Conversation>;
  serviceTimes: ServiceTimeSummary[] | null;
  io: IoSnapshot;
  ioStatus: IoSeriesStatus | null;
  traceroute: Record<string, TracerouteHop[]>;
  traceInFlight: Record<string, boolean>;
  // capture and agent status
  agentConnected: boolean;
  agentMode: AgentStatus | null;
  captureFileStatus: CaptureFileStatus | null;
  captureFileError: string | null;
  /** KAN-327: capture files finalized this session, newest first. */
  finalizedFiles: CaptureFileFinalized[];
  captureStats: CaptureStats | null;
  stats: SystemStats | null;
  captureConfig: CaptureConfig | null;
  captureConfigError: string | null;
  availableInterfaces: NetworkInterface[];
  interfaceError: string | null;
  interfaceLoading: boolean;
  // feed status
  lastCompleteTickAt: number | null;
  stale: boolean;
  deliveryLoss: DeliveryLoss | null;
  signInState: SignInState;
  bufferLimits: BufferLimits;
  // the page's control/command error banner
  controlError: string | null;
  // ownership enrichment (lib/datalayer/enrichment.ts)
  enrichmentMode: 'off' | 'on-demand' | 'background';
  disclosureText: string | null;
  lookingUpIds: Set<string>;
  unavailableIds: Set<string>;
}

export type SliceKey = keyof SliceValues;

export const SLICE_INITIAL: { [K in SliceKey]: () => SliceValues[K] } = {
  connections: () => [],
  packets: () => [],
  decryptedSegments: () => [],
  findings: () => [],
  historyRx: () => [],
  historyTx: () => [],
  liveLayers: () => ({}) as never,
  protocolHierarchy: () => null,
  endpoints: () => ({ status: 'waiting' }),
  conversations: () => ({ status: 'waiting' }),
  serviceTimes: () => null,
  io: () => {
    const history = createHistory();
    return { history, version: history.version };
  },
  ioStatus: () => null,
  traceroute: () => ({}),
  traceInFlight: () => ({}),
  agentConnected: () => false,
  agentMode: () => null,
  captureFileStatus: () => null,
  captureFileError: () => null,
  finalizedFiles: () => [],
  captureStats: () => null,
  stats: () => null,
  captureConfig: () => null,
  captureConfigError: () => null,
  availableInterfaces: () => [],
  interfaceError: () => null,
  interfaceLoading: () => false,
  lastCompleteTickAt: () => null,
  stale: () => false,
  deliveryLoss: () => null,
  signInState: () => 'unknown',
  bufferLimits: () => ({ packets: 100, decrypted: 100, connections: 200 }),
  controlError: () => null,
  enrichmentMode: () => 'off',
  disclosureText: () => null,
  lookingUpIds: () => new Set(),
  unavailableIds: () => new Set(),
};

export const SLICE_KEYS = Object.keys(SLICE_INITIAL) as SliceKey[];

/**
 * The slices eviction may reset: live data the feed refills. Settings and
 * state (buffer limits, sign-in, capture config, connection and trace
 * status) are never reset by eviction, since nothing would restore them
 * until the agent happened to send them again.
 */
export const EVICTABLE: ReadonlySet<SliceKey> = new Set<SliceKey>([
  'connections',
  'packets',
  'decryptedSegments',
  'findings',
  'historyRx',
  'historyTx',
  'liveLayers',
  'protocolHierarchy',
  'endpoints',
  'conversations',
  'serviceTimes',
  'io',
]);
