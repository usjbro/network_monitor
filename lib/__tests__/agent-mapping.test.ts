import { describe, expect, it } from 'vitest';
import {
  mapAgentStatusEvent,
  mapCaptureConfigErrorEvent,
  mapCaptureConfigEvent,
  mapCaptureFileStatusEvent,
  mapCaptureStatsEvent,
  mapConnectionClosedEvent,
  mapConnectionEvent,
  mapDecryptionStatusEvent,
  mapConversationRollupEvent,
  mapEndpointRollupEvent,
  mapConnectionsSnapshotEvent,
  mapInterfaceChangedEpoch,
  mapInterfaceErrorEvent,
  mapInterfaceListEvent,
  mapTickBeginEvent,
  TICK_STATE_EVENT_TYPES,
  mapPacketEvent,
  mapProtocolHierarchyEvent,
  mapSystemStatsEvent,
  mapTracerouteHopEvent,
} from '../agent-mapping';
import { Conversation, Endpoint, RollupUpdate } from '../types';

describe('mapDecryptionStatusEvent', () => {
  it('preserves bounded status metadata and tolerates future reasons', () => {
    const event = {
      type: 'decryption_status',
      status: {
        connectionId: 'Tcp-127.0.0.1:443-127.0.0.2:50000',
        direction: 'server_to_client',
        status: 'desynchronized',
        reason: 'future_reason',
      },
    };
    expect(mapDecryptionStatusEvent(event)).toEqual({
      connectionId: 'Tcp-127.0.0.1:443-127.0.0.2:50000',
      direction: 'server_to_client',
      status: 'desynchronized',
      reason: 'future_reason',
    });
  });
});

describe('mapConnectionEvent', () => {
  it('maps agent wire JSON to a NetworkConnection', () => {
    const wire = {
      id: 'tcp-192.168.1.10:51000-93.184.216.34:443',
      protocol: 'HTTPS/TLS',
      appLayerProtocol: 'HTTPS/TLS',
      transportProtocol: 'TCP',
      osiStack: 'L4:TCP -> L3:IP',
      localAddr: '192.168.1.10',
      localPort: 51000,
      remoteAddr: '93.184.216.34',
      remotePort: 443,
      processName: 'Safari',
      pid: 1234,
      rxSpeed: 1024,
      txSpeed: 512,
      rxBytesTotal: 4096,
      txBytesTotal: 2048,
      latencyMs: 20,
      packetLoss: 0,
      status: 'ESTABLISHED',
      encryption: 'TLS',
      sparkline: [1, 2, 3],
    };

    const connection = mapConnectionEvent(wire);

    expect(connection.id).toBe(wire.id);
    expect(connection.transportProtocol).toBe('TCP');
    expect(connection.processName).toBe('Safari');
    expect(connection.pid).toBe(1234);
    expect(connection.status).toBe('ESTABLISHED');
  });

  it('throws on a malformed event rather than silently producing garbage', () => {
    expect(() => mapConnectionEvent({ id: 'incomplete' })).toThrow();
  });

  it('leaves latencyMs undefined when the agent measured none (JAM-156)', () => {
    const wire = {
      id: 'udp-192.168.1.10:53000-8.8.8.8:53', protocol: 'DNS', appLayerProtocol: 'DNS',
      transportProtocol: 'UDP', osiStack: 'L4:UDP -> L3:IP', localAddr: '192.168.1.10',
      localPort: 53000, remoteAddr: '8.8.8.8', remotePort: 53, processName: 'mDNSResponder',
      pid: 99, rxSpeed: 0, txSpeed: 0, rxBytesTotal: 0, txBytesTotal: 0, packetLoss: 0,
      status: 'ESTABLISHED', encryption: '', sparkline: [],
    };
    expect(mapConnectionEvent(wire).latencyMs).toBeUndefined();
    expect(mapConnectionEvent({ ...wire, latencyMs: 12.5 }).latencyMs).toBe(12.5);
  });

  it('carries ja3Fingerprint/ja3Label through when present', () => {
    const wire = {
      id: 'tcp-192.168.1.10:51000-93.184.216.34:443',
      protocol: 'HTTPS/TLS',
      appLayerProtocol: 'HTTPS/TLS',
      transportProtocol: 'TCP',
      osiStack: 'L4:TCP -> L3:IP',
      localAddr: '192.168.1.10',
      localPort: 51000,
      remoteAddr: '93.184.216.34',
      remotePort: 443,
      processName: 'Safari',
      pid: 1234,
      rxSpeed: 1024,
      txSpeed: 512,
      rxBytesTotal: 4096,
      txBytesTotal: 2048,
      latencyMs: 20,
      packetLoss: 0,
      status: 'ESTABLISHED',
      encryption: 'TLS',
      sparkline: [1, 2, 3],
      ja3Fingerprint: 'deadbeef',
      ja3Label: 'matches Chrome 12x',
    };

    const connection = mapConnectionEvent(wire);

    expect(connection.ja3Fingerprint).toBe('deadbeef');
    expect(connection.ja3Label).toBe('matches Chrome 12x');
  });

  it('leaves ja3Fingerprint/ja3Label undefined when absent from the wire event', () => {
    const wire = {
      id: 'tcp-192.168.1.10:51000-93.184.216.34:443',
      protocol: 'HTTPS/TLS',
      appLayerProtocol: 'HTTPS/TLS',
      transportProtocol: 'TCP',
      osiStack: 'L4:TCP -> L3:IP',
      localAddr: '192.168.1.10',
      localPort: 51000,
      remoteAddr: '93.184.216.34',
      remotePort: 443,
      processName: 'Safari',
      pid: 1234,
      rxSpeed: 1024,
      txSpeed: 512,
      rxBytesTotal: 4096,
      txBytesTotal: 2048,
      latencyMs: 20,
      packetLoss: 0,
      status: 'ESTABLISHED',
      encryption: 'TLS',
      sparkline: [1, 2, 3],
    };

    const connection = mapConnectionEvent(wire);

    expect(connection.ja3Fingerprint).toBeUndefined();
    expect(connection.ja3Label).toBeUndefined();
  });
});

describe('mapConnectionClosedEvent', () => {
  it('extracts the id of the closed connection', () => {
    const wire = { type: 'connection_closed', id: 'Tcp-192.168.1.10:51000-93.184.216.34:443' };

    expect(mapConnectionClosedEvent(wire)).toBe(wire.id);
  });

  it('throws on a malformed event rather than silently producing garbage', () => {
    expect(() => mapConnectionClosedEvent({ type: 'connection_closed' })).toThrow();
  });
});

describe('mapPacketEvent', () => {
  const wireField = {
    path: 'tcp.flags.syn',
    label: 'SYN',
    group: 'tcp.flags',
    type: 'bool',
    value: true,
    region: 'header',
    offset: 47,
    len: 1,
  };

  it('maps agent wire JSON to a PacketFrame, passing fields/headerHexDump through unchanged', () => {
    const wire = {
      id: 'pkt-1',
      timestamp: '2026-08-26T00:00:00.000Z',
      relativeTimeMs: 42,
      layer: 4,
      protocol: 'TCP',
      src: '192.168.1.10:51000',
      dst: '93.184.216.34:443',
      length: 60,
      summary: 'TCP SYN',
      hexDump: '00 01 02',
      headerHexDump: 'aa bb cc',
      fields: [wireField],
    };

    const packet = mapPacketEvent(wire);

    expect(packet.id).toBe('pkt-1');
    expect(packet.hexDump).toBe('00 01 02');
    expect(packet.headerHexDump).toBe('aa bb cc');
    expect(packet.fields).toEqual([wireField]);
  });

  it('throws when fields is missing entirely, rather than defaulting to []', () => {
    const wire = {
      id: 'pkt-2',
      timestamp: '2026-08-26T00:00:00.000Z',
      relativeTimeMs: 42,
      layer: 4,
      protocol: 'TCP',
      src: '192.168.1.10:51000',
      dst: '93.184.216.34:443',
      length: 60,
      summary: 'TCP SYN',
      hexDump: '00 01 02',
      headerHexDump: 'aa bb cc',
      // fields intentionally omitted
    };

    expect(() => mapPacketEvent(wire)).toThrow('agent event missing required field "fields"');
  });
});

describe('mapTracerouteHopEvent', () => {
  // Real wire shape (capture-agent/src/wire.rs's `TracerouteHop { hop:
  // Box<TracerouteHopJson> }`): fields nest under `hop`, not flat on the
  // event — see docs/wire-protocol.md. A flat fixture here is exactly what
  // let issue #46 (traceroute_hop events silently dropped) ship undetected.
  it('maps a hop with a response', () => {
    const event = { type: 'traceroute_hop', hop: { targetIp: '93.184.216.34', hopNumber: 4, hopIp: '12.122.1.1', rttMs: 18.4 } };
    const hop = mapTracerouteHopEvent(event);
    expect(hop).toEqual({ targetIp: '93.184.216.34', hopNumber: 4, hopIp: '12.122.1.1', rttMs: 18.4, location: undefined });
  });

  it('maps a no-response hop with hopIp/rttMs undefined, not throwing', () => {
    const event = { type: 'traceroute_hop', hop: { targetIp: '93.184.216.34', hopNumber: 5 } };
    const hop = mapTracerouteHopEvent(event);
    expect(hop.hopIp).toBeUndefined();
    expect(hop.rttMs).toBeUndefined();
  });

  it('throws on an event with no "hop" field at all', () => {
    const event = { type: 'traceroute_hop', targetIp: '93.184.216.34', hopNumber: 4 };
    expect(() => mapTracerouteHopEvent(event)).toThrow('missing "hop" field');
  });

  // KAN-226: with MEASUREMENTS=1 the agent adds the hop's traceroute session.
  it('keeps a sessionId when present', () => {
    const event = { type: 'traceroute_hop', hop: { targetIp: '198.51.100.9', hopNumber: 1, sessionId: 'ms-1765700000000-0' } };
    expect(mapTracerouteHopEvent(event).sessionId).toBe('ms-1765700000000-0');
  });

  it('keeps the hop and drops a sessionId that is not a string', () => {
    const event = { type: 'traceroute_hop', hop: { targetIp: '198.51.100.9', hopNumber: 1, sessionId: 7 } };
    const hop = mapTracerouteHopEvent(event);
    expect(hop.hopNumber).toBe(1);
    expect(hop.sessionId).toBeUndefined();
  });

  it('leaves sessionId undefined when absent', () => {
    const event = { type: 'traceroute_hop', hop: { targetIp: '198.51.100.9', hopNumber: 1 } };
    expect(mapTracerouteHopEvent(event)).not.toHaveProperty('sessionId', expect.anything());
    expect(mapTracerouteHopEvent(event).sessionId).toBeUndefined();
  });
});

describe('mapProtocolHierarchyEvent', () => {
  // Real wire shape (capture-agent/src/wire.rs's `ProtocolHierarchyUpdate {
  // hierarchy: Box<ProtocolNodeJson> }`): fields nest under `hierarchy`, not
  // flat on the event — same envelope convention as traceroute_hop above.
  it('maps a nested tree recursively, preserving every level', () => {
    const event = {
      type: 'protocol_hierarchy_update',
      hierarchy: {
        name: 'Capture',
        bytes: 100,
        packets: 1,
        children: [
          {
            name: 'Ethernet',
            bytes: 100,
            packets: 1,
            children: [{ name: 'IP', bytes: 100, packets: 1, children: [] }],
          },
        ],
      },
    };
    const hierarchy = mapProtocolHierarchyEvent(event);
    expect(hierarchy.name).toBe('Capture');
    expect(hierarchy.bytes).toBe(100);
    expect(hierarchy.children[0].name).toBe('Ethernet');
    expect(hierarchy.children[0].children[0].name).toBe('IP');
  });

  it('throws on an event with no "hierarchy" field at all', () => {
    const event = { type: 'protocol_hierarchy_update', bytes: 100 };
    expect(() => mapProtocolHierarchyEvent(event)).toThrow('missing "hierarchy" field');
  });
});

describe('mapCaptureStatsEvent', () => {
  // Same nested-envelope shape as traceroute_hop (capture-agent/src/wire.rs's
  // `CaptureStats { stats: CaptureStatsJson }`) — see issue #61.
  it('maps capture stats with nonzero drops and lag', () => {
    const event = {
      type: 'capture_stats',
      stats: {
        received: 5000,
        dropped: 12,
        ifDropped: 3,
        relayLaggedEvents: 7,
        unparseableFrames: 2,
        totalConnectionsObserved: 42,
        capacityEvictions: 3,
        idleEvictions: 7,
        observedNameEvictions: 5,
      },
    };
    const stats = mapCaptureStatsEvent(event);
    expect(stats).toEqual({
      received: 5000,
      dropped: 12,
      ifDropped: 3,
      relayLaggedEvents: 7,
      unparseableFrames: 2,
      totalConnectionsObserved: 42,
      capacityEvictions: 3,
      idleEvictions: 7,
      observedNameEvictions: 5,
    });
  });

  it('maps healthy zero-drop stats', () => {
    const event = {
      type: 'capture_stats',
      stats: {
        received: 5000,
        dropped: 0,
        ifDropped: 0,
        relayLaggedEvents: 0,
        unparseableFrames: 0,
        totalConnectionsObserved: 5000,
        capacityEvictions: 0,
        idleEvictions: 0,
        observedNameEvictions: 0,
      },
    };
    const stats = mapCaptureStatsEvent(event);
    expect(stats.dropped).toBe(0);
    expect(stats.ifDropped).toBe(0);
    expect(stats.relayLaggedEvents).toBe(0);
    expect(stats.unparseableFrames).toBe(0);
    expect(stats.capacityEvictions).toBe(0);
    expect(stats.idleEvictions).toBe(0);
  });

  it('throws on an event with no "stats" field at all', () => {
    const event = { type: 'capture_stats', received: 5000 };
    expect(() => mapCaptureStatsEvent(event)).toThrow('missing "stats" field');
  });

  it('carries the three horizon/eviction counters (JAM-6/GitHub #73)', () => {
    const event = {
      type: 'capture_stats',
      stats: {
        received: 100,
        dropped: 0,
        ifDropped: 0,
        relayLaggedEvents: 0,
        unparseableFrames: 0,
        totalConnectionsObserved: 42,
        capacityEvictions: 3,
        idleEvictions: 7,
        observedNameEvictions: 5,
      },
    };
    const mapped = mapCaptureStatsEvent(event);
    expect(mapped.totalConnectionsObserved).toBe(42);
    expect(mapped.capacityEvictions).toBe(3);
    expect(mapped.idleEvictions).toBe(7);
    expect(mapped.observedNameEvictions).toBe(5);
  });

  it('maps observedNameEvictions to undefined (not 0) when an older agent omits it, keeping the other stats', () => {
    const event = {
      type: 'capture_stats',
      stats: { received: 1, dropped: 2, ifDropped: 3, relayLaggedEvents: 4, unparseableFrames: 5, totalConnectionsObserved: 6, capacityEvictions: 7, idleEvictions: 8 },
    };
    const mapped = mapCaptureStatsEvent(event);
    expect(mapped.observedNameEvictions).toBeUndefined();
    expect(mapped).toMatchObject({ received: 1, dropped: 2, ifDropped: 3, relayLaggedEvents: 4, unparseableFrames: 5, totalConnectionsObserved: 6, capacityEvictions: 7, idleEvictions: 8 });
  });

  it('throws when a horizon/eviction counter is missing, same as any other required field', () => {
    const event = {
      type: 'capture_stats',
      stats: { received: 100, dropped: 0, ifDropped: 0, relayLaggedEvents: 0, unparseableFrames: 0, totalConnectionsObserved: 42 },
    };
    expect(() => mapCaptureStatsEvent(event)).toThrow('missing required field "capacityEvictions"');
  });
});

describe('mapAgentStatusEvent', () => {
  // Nested envelope under a "status" key, same shape as capture_stats/
  // system_stats/capture_file_status — see docs/wire-protocol.md.
  //
  // These previously used the flat shape, matching the mapper rather than
  // the agent, which is why JAM-150 shipped undetected. Every fixture here
  // is now the shape capture-agent/src/wire.rs actually serializes.
  it('maps a live-mode status with directionAttributionUnavailable false', () => {
    const event = {
      type: 'agent_status',
      status: { interface: 'en0', capturing: true, mode: 'live', directionAttributionUnavailable: false },
    };
    expect(mapAgentStatusEvent(event)).toEqual({
      interface: 'en0',
      capturing: true,
      mode: 'live',
      replaySource: undefined,
      directionAttributionUnavailable: false,
    });
  });

  it('maps a replay-mode status including replaySource', () => {
    const event = {
      type: 'agent_status',
      status: {
        interface: 'unknown (replayed pcapng, no if_name recorded)',
        capturing: true,
        mode: 'replay',
        replaySource: '/tmp/x.pcapng',
        directionAttributionUnavailable: true,
      },
    };
    const mapped = mapAgentStatusEvent(event);
    expect(mapped.mode).toBe('replay');
    expect(mapped.replaySource).toBe('/tmp/x.pcapng');
    expect(mapped.directionAttributionUnavailable).toBe(true);
  });

  it('throws on a malformed event rather than silently producing garbage', () => {
    expect(() => mapAgentStatusEvent({ type: 'agent_status', status: { interface: 'en0' } })).toThrow();
  });

  // The exact regression JAM-150 was: a flat event (what the doc used to
  // describe) must be rejected loudly, not silently mapped, so a future
  // drift back to flat fails here instead of in a browser.
  it('throws on a flat event with no status envelope', () => {
    expect(() =>
      mapAgentStatusEvent({
        type: 'agent_status',
        interface: 'en0',
        capturing: true,
        mode: 'live',
        directionAttributionUnavailable: false,
      })
    ).toThrow(/missing "status" field/);
  });
});

describe('mapCaptureFileStatusEvent', () => {
  // Nested envelope under a "status" key, same shape as capture_stats/
  // system_stats — see epic #55 and docs/wire-protocol.md.
  it('maps an active-writing status including a ring file number', () => {
    const event = {
      type: 'capture_file_status',
      status: { writing: true, path: '/tmp/capture-0001.pcapng', bytesWritten: 4096, ringFile: 1, backpressureDrops: 0 },
    };
    const mapped = mapCaptureFileStatusEvent(event);
    expect(mapped.writing).toBe(true);
    expect(mapped.path).toBe('/tmp/capture-0001.pcapng');
    expect(mapped.bytesWritten).toBe(4096);
    expect(mapped.ringFile).toBe(1);
    expect(mapped.ringTotal).toBeUndefined();
    expect(mapped.autostopReason).toBeUndefined();
  });

  it('maps a stopped, never-started status with no path/ring fields', () => {
    const event = { type: 'capture_file_status', status: { writing: false, bytesWritten: 0, backpressureDrops: 0 } };
    const mapped = mapCaptureFileStatusEvent(event);
    expect(mapped.writing).toBe(false);
    expect(mapped.path).toBeUndefined();
    expect(mapped.bytesWritten).toBe(0);
  });

  it('carries an autostopReason on the one tick a run just stopped itself', () => {
    const event = {
      type: 'capture_file_status',
      status: { writing: false, path: '/tmp/capture-0003.pcapng', bytesWritten: 900000, ringFile: 3, autostopReason: 'totalSize', backpressureDrops: 0 },
    };
    const mapped = mapCaptureFileStatusEvent(event);
    expect(mapped.autostopReason).toBe('totalSize');
  });

  it('throws on a missing status field, matching every other envelope mapper', () => {
    expect(() => mapCaptureFileStatusEvent({ type: 'capture_file_status' })).toThrow('missing "status" field');
  });
});

describe('mapSystemStatsEvent', () => {
  // Same nested-envelope shape as capture_stats/traceroute_hop — see issue #64.
  it('maps a full system_stats event', () => {
    const event = {
      type: 'system_stats',
      stats: {
        hostname: 'osi-gw-01',
        interfaceName: 'en0',
        ipAddress: '192.168.1.104',
        rxTotalMbps: 4.68,
        txTotalMbps: 3.7,
        rxPpsTotal: 480,
        txPpsTotal: 220,
        totalPacketsCaptured: 184200,
      },
    };
    const stats = mapSystemStatsEvent(event);
    expect(stats).toEqual({
      hostname: 'osi-gw-01',
      interfaceName: 'en0',
      ipAddress: '192.168.1.104',
      rxTotalMbps: 4.68,
      txTotalMbps: 3.7,
      rxPpsTotal: 480,
      txPpsTotal: 220,
      totalPacketsCaptured: 184200,
    });
  });

  it('maps an all-zero (healthy, idle) system_stats event without throwing', () => {
    const event = {
      type: 'system_stats',
      stats: {
        hostname: '',
        interfaceName: 'en0',
        ipAddress: '',
        rxTotalMbps: 0,
        txTotalMbps: 0,
        rxPpsTotal: 0,
        txPpsTotal: 0,
        totalPacketsCaptured: 0,
      },
    };
    const stats = mapSystemStatsEvent(event);
    expect(stats.hostname).toBe('');
    expect(stats.rxTotalMbps).toBe(0);
  });

  it('throws on an event with no "stats" field at all', () => {
    const event = { type: 'system_stats', hostname: 'osi-gw-01' };
    expect(() => mapSystemStatsEvent(event)).toThrow('missing "stats" field');
  });
});

describe('mapCaptureConfigEvent', () => {
  // Same nested-envelope shape as mapCaptureStatsEvent/mapSystemStatsEvent
  // above — see issue #68.
  it('maps an active filter and narrowed snap length', () => {
    const event = { type: 'capture_config', config: { filter: 'tcp port 443', snaplen: 96 } };
    const config = mapCaptureConfigEvent(event);
    expect(config).toEqual({ filter: 'tcp port 443', snaplen: 96 });
  });

  it('maps an explicit null filter (no filter active) rather than throwing on it', () => {
    const event = { type: 'capture_config', config: { filter: null, snaplen: 65535 } };
    const config = mapCaptureConfigEvent(event);
    expect(config.filter).toBeNull();
    expect(config.snaplen).toBe(65535);
  });

  it('throws on an event with no "config" field at all', () => {
    const event = { type: 'capture_config', filter: 'tcp port 443' };
    expect(() => mapCaptureConfigEvent(event)).toThrow('missing "config" field');
  });
});

describe('mapCaptureConfigErrorEvent', () => {
  it('extracts the error message', () => {
    const event = { type: 'capture_config_error', message: 'invalid capture filter: syntax error' };
    expect(mapCaptureConfigErrorEvent(event)).toBe('invalid capture filter: syntax error');
  });

  it('throws on an event with no "message" field at all', () => {
    const event = { type: 'capture_config_error' };
    expect(() => mapCaptureConfigErrorEvent(event)).toThrow('missing required field "message"');
  });
});

describe('mapInterfaceListEvent', () => {
  it('maps a list of capturable interfaces with their addresses', () => {
    const event = {
      type: 'interface_list',
      interfaces: [
        { name: 'en0', addresses: ['192.168.1.104'] },
        { name: 'lo0', addresses: ['127.0.0.1', '::1'] },
      ],
    };
    const interfaces = mapInterfaceListEvent(event);
    expect(interfaces).toEqual([
      { name: 'en0', addresses: ['192.168.1.104'] },
      { name: 'lo0', addresses: ['127.0.0.1', '::1'] },
    ]);
  });

  it('maps an empty list without throwing (no capturable interfaces)', () => {
    const event = { type: 'interface_list', interfaces: [] };
    expect(mapInterfaceListEvent(event)).toEqual([]);
  });

  it('throws on an event with no "interfaces" field at all', () => {
    const event = { type: 'interface_list' };
    expect(() => mapInterfaceListEvent(event)).toThrow('missing "interfaces" field');
  });
});

// KAN-131. The bounds from the design's D4 example.
function rollupBounds(): Record<string, unknown> {
  return {
    cap: 50000, topN: 200,
    tracked: 50000, evictions: 812, unkeyed: 0,
    sinceMs: 1200, horizonMs: 41200,
    totals: { rxBytes: 9, txBytes: 9, rxPackets: 9, txPackets: 9 },
    evicted: { rxBytes: 1, txBytes: 1, rxPackets: 1, txPackets: 1 },
  };
}

function rollupRow(): Record<string, unknown> {
  return {
    historyComplete: true, rxBytesTotal: 4096, txBytesTotal: 2048,
    rxPacketsTotal: 12, txPacketsTotal: 8, rxSpeed: 1024, txSpeed: 512,
    flowCount: 3, firstSeenMs: 10, lastSeenMs: 5000, processName: 'Safari', pid: 1234,
  };
}

const ROLLUPS = [
  {
    type: 'endpoint_rollup',
    key: 'endpoints',
    map: mapEndpointRollupEvent as (json: unknown) => RollupUpdate<Endpoint | Conversation>,
    row: (): Record<string, unknown> => ({ host: '93.184.216.34', ...rollupRow() }),
    addresses: ['host'],
    numbers: [] as string[],
    labels: ['ja3Label', 'observedName'],
  },
  {
    type: 'conversation_rollup',
    key: 'conversations',
    map: mapConversationRollupEvent as (json: unknown) => RollupUpdate<Endpoint | Conversation>,
    row: (): Record<string, unknown> => ({
      localAddr: '192.168.1.10', remoteAddr: '93.184.216.34', durationMs: 300, ...rollupRow(),
    }),
    addresses: ['localAddr', 'remoteAddr'],
    numbers: ['durationMs'],
    labels: ['ja3Label'],
  },
];

describe.each(ROLLUPS)('$type mapper', ({ type, key, map, row, addresses, numbers, labels }) => {
  const event = (rows: unknown, bounds: unknown = rollupBounds()) => ({ type, [key]: rows, bounds });

  it('maps rows and bounds with every field intact', () => {
    const optional = Object.fromEntries(labels.map((label) => [label, `${label} text`]));
    const wire = { ...row(), ...optional };
    expect(map(event([wire]))).toEqual({ rows: [{ ...wire, enrichment: undefined }], bounds: rollupBounds() });
  });

  it('maps absent labels to undefined and never sets a PTR name', () => {
    const [mapped] = map(event([row()])).rows;
    expect(mapped).toEqual({ ...row(), enrichment: undefined });
    expect(mapped.remoteHostname).toBeUndefined();
  });

  it('keeps historyComplete false', () => {
    expect(map(event([{ ...row(), historyComplete: false }])).rows[0].historyComplete).toBe(false);
  });

  it('accepts an empty list, with keys tracked or without', () => {
    expect(map(event([])).rows).toEqual([]);
    expect(map(event([], { ...rollupBounds(), tracked: 0 })).rows).toEqual([]);
  });

  it('accepts an empty process name', () => {
    expect(map(event([{ ...row(), processName: '' }])).rows[0].processName).toBe('');
  });

  it('accepts null since and horizon', () => {
    const { bounds } = map(event([], { ...rollupBounds(), sinceMs: null, horizonMs: null }));
    expect(bounds.sinceMs).toBeNull();
    expect(bounds.horizonMs).toBeNull();
  });

  it('accepts counters above 2^53, as saturated or re-encoded floats', () => {
    const big = 2 ** 60;
    const update = map(event(
      [{ ...row(), rxBytesTotal: big, txBytesTotal: 2 ** 64 }],
      { ...rollupBounds(), evictions: big, totals: { rxBytes: big, txBytes: big, rxPackets: big, txPackets: big } },
    ));
    expect(update.rows[0].rxBytesTotal).toBe(big);
    expect(update.rows[0].txBytesTotal).toBe(2 ** 64);
    expect(update.bounds.evictions).toBe(big);
    expect(update.bounds.totals.txPackets).toBe(big);
  });

  it('preserves row order', () => {
    const addresses3 = ['10.0.0.9', '10.0.0.1', '10.0.0.5'];
    const rows = addresses3.map((addr) => ({ ...row(), [addresses[addresses.length - 1]]: addr }));
    expect(map(event(rows)).rows.map((r) => ('host' in r ? r.host : r.remoteAddr))).toEqual(addresses3);
  });

  it('keeps packet-derived text exactly as sent', () => {
    const evil = '<img src=x onerror=alert(1)>';
    const [mapped] = map(event([{ ...row(), processName: evil, ja3Label: evil }])).rows;
    expect(mapped.processName).toBe(evil);
    expect(mapped.ja3Label).toBe(evil);
  });

  describe('rejects', () => {
    it.each([null, undefined, 'x', 7])('an event that is %s', (json) => {
      expect(() => map(json)).toThrow();
    });

    it.each([undefined, null, {}, 'x', 1])('rows that are %s', (rows) => {
      expect(() => map(event(rows))).toThrow(key);
    });

    it.each([undefined, null, 'x', 1])('bounds that are %s', (bounds) => {
      expect(() => map({ type, [key]: [], bounds })).toThrow('bounds');
    });

    // "missing" removes the key; the rest are values JSON or the relay could carry.
    const badNumbers: [string, unknown][] = [
      ['missing', undefined], ['null', null], ['a string', '1'], ['negative', -1],
      ['NaN', NaN], ['infinite', Infinity],
    ];

    describe.each(['cap', 'topN', 'tracked', 'evictions', 'unkeyed'])('bounds.%s', (field) => {
      it.each(badNumbers)('%s', (_label, value) => {
        expect(() => map(event([], { ...rollupBounds(), [field]: value }))).toThrow(field);
      });
    });

    describe.each(['sinceMs', 'horizonMs'])('bounds.%s', (field) => {
      it.each(badNumbers.filter(([label]) => label !== 'null'))('%s', (_label, value) => {
        expect(() => map(event([], { ...rollupBounds(), [field]: value }))).toThrow(field);
      });
    });

    describe.each(['totals', 'evicted'])('bounds.%s', (part) => {
      it.each([undefined, null, 'x', 1])('that is %s', (value) => {
        expect(() => map(event([], { ...rollupBounds(), [part]: value }))).toThrow(part);
      });
      describe.each(['rxBytes', 'txBytes', 'rxPackets', 'txPackets'])('%s', (field) => {
        it.each(badNumbers)('%s', (_label, value) => {
          const bounds = rollupBounds();
          expect(() => map(event([], { ...bounds, [part]: { ...(bounds[part] as object), [field]: value } }))).toThrow(field);
        });
      });
    });

    it.each(['cap', 'topN'])('bounds.%s below 1', (field) => {
      expect(() => map(event([], { ...rollupBounds(), tracked: 0, [field]: 0 }))).toThrow(field);
    });

    it('tracked above cap', () => {
      expect(() => map(event([], { ...rollupBounds(), cap: 10, tracked: 11 }))).toThrow('tracked');
    });

    it('more rows than tracked, but not as many', () => {
      const rows = [row(), row()];
      expect(() => map(event(rows, { ...rollupBounds(), tracked: 1 }))).toThrow('rows');
      expect(map(event(rows, { ...rollupBounds(), tracked: 2 })).rows).toHaveLength(2);
    });

    it('more rows than 4 x topN, but not as many', () => {
      const rows = Array.from({ length: 5 }, row);
      expect(() => map(event(rows, { ...rollupBounds(), topN: 1 }))).toThrow('rows');
      expect(map(event(rows.slice(1), { ...rollupBounds(), topN: 1 })).rows).toHaveLength(4);
    });

    it.each([null, 'x', 1, undefined])('a row that is %s', (bad) => {
      expect(() => map(event([row(), bad]))).toThrow('row');
    });

    it.each([undefined, null, 1, 'true'])('historyComplete %s', (value) => {
      expect(() => map(event([{ ...row(), historyComplete: value }]))).toThrow('historyComplete');
    });

    it.each(addresses.flatMap((field) => [undefined, null, 1, ''].map((value) => [field, value])))('%s %j', (field, value) => {
      expect(() => map(event([{ ...row(), [field as string]: value }]))).toThrow(field as string);
    });

    it.each([undefined, null, 1])('processName %s', (value) => {
      expect(() => map(event([{ ...row(), processName: value }]))).toThrow('processName');
    });

    it.each(labels.flatMap((field) => [null, 1, {}].map((value) => [field, value])))('%s %j', (field, value) => {
      expect(() => map(event([{ ...row(), [field as string]: value }]))).toThrow(field as string);
    });

    describe.each([
      'rxBytesTotal', 'txBytesTotal', 'rxPacketsTotal', 'txPacketsTotal', 'rxSpeed', 'txSpeed',
      'flowCount', 'firstSeenMs', 'lastSeenMs', 'pid', ...numbers,
    ])('row %s', (field) => {
      it.each(badNumbers)('%s', (_label, value) => {
        expect(() => map(event([{ ...row(), [field]: value }]))).toThrow(field);
      });
    });
  });
});

// KAN-314: tick framing and the interface epoch.
describe('mapTickBeginEvent', () => {
  it('reads the tick number, epoch and agent time', () => {
    expect(mapTickBeginEvent({ type: 'tick_begin', tick: 7, interfaceEpoch: 2, agentTimeMs: 1790400000000 }))
      .toEqual({ tick: 7, interfaceEpoch: 2, agentTimeMs: 1790400000000 });
  });

  it.each([
    ['a missing tick', { interfaceEpoch: 0, agentTimeMs: 0 }],
    ['a fractional epoch', { tick: 1, interfaceEpoch: 0.5, agentTimeMs: 0 }],
    ['a negative tick', { tick: -1, interfaceEpoch: 0, agentTimeMs: 0 }],
    ['a string epoch', { tick: 1, interfaceEpoch: '1', agentTimeMs: 0 }],
  ])('rejects %s', (_what, event) => {
    expect(() => mapTickBeginEvent({ type: 'tick_begin', ...event })).toThrow();
  });
});

describe('mapConnectionsSnapshotEvent', () => {
  const row = {
    id: 'Tcp-192.168.1.10:51000-93.184.216.34:443', protocol: 'HTTPS/TLS', appLayerProtocol: 'HTTPS/TLS',
    transportProtocol: 'TCP', osiStack: 'L4:Tcp -> L3:IP', localAddr: '192.168.1.10', localPort: 51000,
    remoteAddr: '93.184.216.34', remotePort: 443, processName: 'Safari', pid: 1234, rxSpeed: 1, txSpeed: 2,
    rxBytesTotal: 3, txBytesTotal: 4, packetLoss: 0, status: 'ESTABLISHED', encryption: 'TLS', sparkline: [],
  };

  it('maps a part and each of its rows', () => {
    const snapshot = mapConnectionsSnapshotEvent({ type: 'connections_snapshot', tick: 9, part: 2, parts: 3, connections: [row] });
    expect(snapshot).toMatchObject({ tick: 9, part: 2, parts: 3 });
    expect(snapshot.connections).toHaveLength(1);
    expect(snapshot.connections[0]).toMatchObject({ id: row.id, processName: 'Safari', remotePort: 443 });
  });

  it('maps an empty part', () => {
    expect(mapConnectionsSnapshotEvent({ type: 'connections_snapshot', tick: 1, part: 1, parts: 1, connections: [] }).connections).toEqual([]);
  });

  it.each([
    ['part above parts', { tick: 1, part: 3, parts: 2, connections: [] }],
    ['no parts', { tick: 1, part: 1, parts: 0, connections: [] }],
    ['part 0', { tick: 1, part: 0, parts: 1, connections: [] }],
    ['no connection list', { tick: 1, part: 1, parts: 1 }],
    ['a malformed row', { tick: 1, part: 1, parts: 1, connections: [{ id: 'x' }] }],
  ])('rejects %s', (_what, event) => {
    expect(() => mapConnectionsSnapshotEvent({ type: 'connections_snapshot', ...event })).toThrow();
  });
});

describe('mapInterfaceChangedEpoch', () => {
  it('reads interfaceEpoch, and 0 from an agent that predates it', () => {
    const interfaceJson = { name: 'en1', ipAddress: '10.0.0.5' };
    expect(mapInterfaceChangedEpoch({ type: 'interface_changed', interface: interfaceJson, interfaceEpoch: 3 })).toBe(3);
    expect(mapInterfaceChangedEpoch({ type: 'interface_changed', interface: interfaceJson })).toBe(0);
  });

  it('rejects a malformed epoch', () => {
    expect(() => mapInterfaceChangedEpoch({ type: 'interface_changed', interfaceEpoch: -1 })).toThrow();
  });
});

describe('TICK_STATE_EVENT_TYPES', () => {
  it('lists exactly the events a tick carries', () => {
    expect([...TICK_STATE_EVENT_TYPES].sort()).toEqual([
      'agent_status', 'capture_file_status', 'capture_stats', 'connections_snapshot', 'conversation_rollup',
      'endpoint_rollup', 'layer_update', 'protocol_hierarchy_update', 'service_time_update', 'system_stats',
    ]);
  });
});

describe('mapInterfaceErrorEvent', () => {
  it('extracts the error message', () => {
    const event = { type: 'interface_error', message: 'no such interface: en9' };
    expect(mapInterfaceErrorEvent(event)).toBe('no such interface: en9');
  });

  it('throws on an event with no "message" field at all', () => {
    const event = { type: 'interface_error' };
    expect(() => mapInterfaceErrorEvent(event)).toThrow('missing required field "message"');
  });
});
