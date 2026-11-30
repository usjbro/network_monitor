// Ethernet/IPv4/TCP with real header lengths, checksums and sequence space.
// Addresses are documentation-only. Time is fixed, even for realtime replay.
const local = Buffer.from([192, 0, 2, 1]);
const remote = Buffer.from([198, 51, 100, 80]);
export const connectionId = (port: number) => `Tcp-192.0.2.1:${port}-198.51.100.80:80`;
const endpointsId = (a: string, b: string) => `Tcp-${a}-${b}`;
// When both endpoints are local, the agent's canonical local side is the
// smaller (IP string, port) pair (docs/wire-protocol.md "Local conversations").
// `swapped` makes 198.51.100.80 the client, so the client sorts after the server.
export function bothLocalIds(port: number, swapped: boolean) {
  const client = `${swapped ? '198.51.100.80' : '192.0.2.1'}:${port}`;
  const server = `${swapped ? '192.0.2.1' : '198.51.100.80'}:80`;
  const clientFirst = !swapped;
  const [first, second] = clientFirst ? [client, server] : [server, client];
  return { id: endpointsId(first, second), reversed: endpointsId(second, first), clientIsLocal: clientFirst };
}
export const fixturePorts = [51000, 51001, 51002, 51003, 51004, 51005, 51006, 51007];
export const hostileText = '<b id="fixture-markup">capture text</b>';
const credential = 'fixture-only';
const requestText = `GET /demo HTTP/1.1\r\nAuthorization: ${credential}\r\n\r\n`;
export const maskedRequest = requestText.replace(credential, '*'.repeat(credential.length));
export const credentialMask = { start: requestText.indexOf(credential), len: credential.length, reason: 'credential' };
export const responseText = `HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n${hostileText}\n`;
export const pagingTail = 'fixture second-page end\n';
export const pagingText = 'fixture page line\n'.repeat(1900) + pagingTail;
export const tlsUpgradePrefix = 'prefix line\n'.repeat(1706) + '0123456\n';

function checksum(bytes: Buffer) {
  let sum = 0;
  for (let i = 0; i < bytes.length; i += 2) sum += bytes[i] * 256 + (bytes[i + 1] ?? 0);
  while (sum >>> 16) sum = (sum & 0xffff) + (sum >>> 16);
  return (~sum) & 0xffff;
}

export function browserPcap(auditPayload: string, swapEndpoints = false): Buffer {
  const [clientAddr, serverAddr] = swapEndpoints ? [remote, local] : [local, remote];
  const global = Buffer.alloc(24);
  global.writeUInt32LE(0xa1b2c3d4);
  global.writeUInt16LE(2, 4);
  global.writeUInt16LE(4, 6);
  global.writeUInt32LE(65535, 16);
  global.writeUInt32LE(1, 20);
  const blocks = [global];
  let tickMs = 0;
  let packetId = 0;
  function conversation(port: number) {
    const seq = [1000, 50000];
    function send(server: boolean, flags: number, payload = Buffer.alloc(0), cutBy = 0) {
      const i = Number(server);
      const src = server ? serverAddr : clientAddr;
      const dst = server ? clientAddr : serverAddr;
      const tcp = Buffer.alloc(20);
      tcp.writeUInt16BE(server ? 80 : port);
      tcp.writeUInt16BE(server ? port : 80, 2);
      tcp.writeUInt32BE(seq[i], 4);
      if (flags & 16) tcp.writeUInt32BE(seq[1 - i], 8);
      tcp[12] = 0x50;
      tcp[13] = flags;
      tcp.writeUInt16BE(65535, 14);
      const length = tcp.length + payload.length;
      tcp.writeUInt16BE(checksum(Buffer.concat([src, dst, Buffer.from([0, 6, length >> 8, length & 255]), tcp, payload])), 16);
      const ip = Buffer.alloc(20);
      ip[0] = 0x45;
      ip.writeUInt16BE(20 + length, 2);
      ip.writeUInt16BE(++packetId, 4);
      ip[8] = 64;
      ip[9] = 6;
      src.copy(ip, 12);
      dst.copy(ip, 16);
      ip.writeUInt16BE(checksum(ip), 10);
      const frame = Buffer.concat([Buffer.from('00112233445566778899aabb0800', 'hex'), ip, tcp, payload]);
      const record = Buffer.alloc(16);
      record.writeUInt32LE(1794120000 + Math.floor(tickMs / 1000));
      record.writeUInt32LE((tickMs % 1000) * 1000, 4);
      record.writeUInt32LE(frame.length - cutBy, 8);
      record.writeUInt32LE(frame.length, 12);
      blocks.push(record, frame.subarray(0, frame.length - cutBy));
      seq[i] += payload.length + Number(Boolean(flags & 2)) + Number(Boolean(flags & 1));
      tickMs++;
    }
    send(false, 2);
    send(true, 18);
    send(false, 16);
    return { send, seq };
  }
  const http = conversation(51000);
  for (const part of [requestText.slice(0, 22), requestText.slice(22, -8), requestText.slice(-8)]) {
    http.send(false, 24, Buffer.from(part));
  }
  http.send(true, 24, Buffer.from(responseText.slice(0, 31)));
  http.send(true, 25, Buffer.from(responseText.slice(31)));
  http.send(false, 17);

  for (const port of [51001, 51002]) {
    const flow = conversation(port);
    flow.send(false, 24, Buffer.from('prefix\n'));
    if (port === 51002) {
      // Cut inside the TCP header: the pre-parse capture notifier must see it.
      flow.send(false, 24, Buffer.from('lost'), 16);
    } else {
      flow.seq[0] += 4;
    }
    flow.send(false, 25, Buffer.from('tail\nvisible\n'));
    // The gap expires after 2 s of recorded time. Settle the ordinary
    // gap before recording the cut, since recent snaplen evidence is global.
    tickMs += 2100;
    flow.send(true, 17);
  }
  const records = Buffer.from('17030300036162631703030003646566', 'hex');
  conversation(51003).send(false, 25, records);
  const upgrade = conversation(51004);
  // First candidate outside the initial 20 KiB TLS classification window.
  for (let i = 0; i < tlsUpgradePrefix.length; i += 1200) {
    upgrade.send(false, 24, Buffer.from(tlsUpgradePrefix.slice(i, i + 1200)));
  }
  upgrade.send(false, 25, records);

  const paged = conversation(51006);
  for (let i = 0; i < pagingText.length; i += 1200) {
    paged.send(false, 24, Buffer.from(pagingText.slice(i, i + 1200)));
  }
  paged.send(false, 17);
  paged.send(true, 17);

  const audit = conversation(51007);
  audit.send(false, 25, Buffer.from(auditPayload));
  audit.send(true, 17);

  // At EOF the capture clock freezes here. This direction stays pending
  // even across browser navigations many wall-clock seconds later.
  conversation(51005).send(false, 24, Buffer.from('pending fixture bytes\n'));
  return Buffer.concat(blocks);
}
