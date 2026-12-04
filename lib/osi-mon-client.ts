// JAM-185: the source of `osi-mon`, the terminal client /api/install writes
// to ~/.local/bin. It used to print hardcoded per-layer "Gbps" figures,
// Math.random() throughput and a constant uptime. Now it reads the same
// /api/stream SSE feed the web UI does and prints only what the agent
// reported:
//
// - `system_stats`: host identity, total Mbps/pps, packets captured.
// - `layer_update`: rates for layers 3, 4 and 7, the only ones the agent
//   measures. Layers 1, 2, 5 and 6 are listed as not measured separately.
//
// Until a report arrives, or while the server or agent is unreachable, it
// says so and shows no figures.
//
// The program is plain Node with no dependencies, and is embedded in a
// quoted (non-expanding) heredoc, so it must never contain a line that is
// exactly `EOF`. `String.raw` keeps its escape sequences (`\x1b`, `\n`) as
// source text for Node to interpret, not for this file to.

import { capturedCharacterPolicySource } from './safe-characters';

export function osiMonClientSource(origin: string): string {
  return String.raw`#!/usr/bin/env node
// osi-mon: a terminal view of Network Monitor's live counters.
// Every figure comes from the server's /api/stream. Nothing is estimated.
'use strict';

const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const SERVER_URL = ${JSON.stringify(origin)};
const RECONNECT_MS = 2000;
// Bound on a partial SSE event held between chunks.
const MAX_BUFFERED = 1048576;

const C = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[90m',
  green: '\x1b[32m',
  cyan: '\x1b[36m',
  yellow: '\x1b[33m',
  red: '\x1b[31m',
};

const LAYERS = [
  { num: 7, name: 'L7: APPLICATION' },
  { num: 6, name: 'L6: PRESENTATION' },
  { num: 5, name: 'L5: SESSION' },
  { num: 4, name: 'L4: TRANSPORT' },
  { num: 3, name: 'L3: NETWORK' },
  { num: 2, name: 'L2: DATA LINK' },
  { num: 1, name: 'L1: PHYSICAL' },
];
// The agent counts IP, transport and application bytes only.
const UNMEASURED = [1, 2, 5, 6];

const state = {
  problem: 'Connecting to ' + SERVER_URL + ' ...',
  agentConnected: null,
  system: null,
  layers: {},
};
let retryPending = false;

${capturedCharacterPolicySource()}

function safe(text) {
  return escapeCapturedText(String(text));
}

function isNumber(value) {
  return typeof value === 'number' && isFinite(value);
}

function rate(bytesPerSec) {
  if (!isNumber(bytesPerSec)) return 'n/a';
  if (bytesPerSec < 1024) return bytesPerSec.toFixed(0) + ' B/s';
  if (bytesPerSec < 1024 * 1024) return (bytesPerSec / 1024).toFixed(1) + ' KB/s';
  if (bytesPerSec < 1024 * 1024 * 1024) return (bytesPerSec / (1024 * 1024)).toFixed(2) + ' MB/s';
  return (bytesPerSec / (1024 * 1024 * 1024)).toFixed(2) + ' GB/s';
}

function fixed(value, digits, unit) {
  return isNumber(value) ? value.toFixed(digits) + unit : 'n/a';
}

function clearFigures() {
  state.system = null;
  state.layers = {};
}

function render() {
  const lines = [];
  lines.push(C.green + C.bold + 'osi-mon' + C.reset + C.dim + '  ' + safe(SERVER_URL) + '  ' + new Date().toLocaleTimeString() + C.reset);
  lines.push('');
  const hasFigures = state.system !== null || Object.keys(state.layers).length > 0;
  if (state.problem) {
    lines.push(C.yellow + state.problem + C.reset);
  } else if (state.agentConnected === false) {
    lines.push(C.red + 'Agent disconnected: the server is up but is not receiving data from the capture agent.' + C.reset);
  } else if (!hasFigures) {
    lines.push(C.dim + 'Connected. Waiting for the agent to report...' + C.reset);
  } else {
    const s = state.system;
    if (s) {
      lines.push(C.bold + 'Host ' + C.reset + safe(s.hostname || '(unknown)') +
        C.dim + '  interface ' + C.reset + safe(s.interfaceName || '(unknown)') +
        C.dim + '  address ' + C.reset + safe(s.ipAddress || '(none)'));
      lines.push(C.bold + 'Total ' + C.reset +
        C.green + 'RX ' + fixed(s.rxTotalMbps, 2, ' Mbps') + C.reset + '  ' +
        C.cyan + 'TX ' + fixed(s.txTotalMbps, 2, ' Mbps') + C.reset + '  ' +
        C.green + 'RX ' + fixed(s.rxPpsTotal, 0, ' pps') + C.reset + '  ' +
        C.cyan + 'TX ' + fixed(s.txPpsTotal, 0, ' pps') + C.reset);
      lines.push(C.dim + (isNumber(s.totalPacketsCaptured) ? s.totalPacketsCaptured : 'n/a') + ' packets captured' + C.reset);
      lines.push('');
    }
    LAYERS.forEach(function (layer) {
      const label = C.bold + (layer.name + '                  ').slice(0, 18) + C.reset;
      const stats = state.layers[layer.num];
      if (stats) {
        lines.push(label + C.green + 'RX ' + rate(stats.rxSpeed) + C.reset + '  ' + C.cyan + 'TX ' + rate(stats.txSpeed) + C.reset);
      } else if (UNMEASURED.indexOf(layer.num) !== -1) {
        lines.push(label + C.dim + 'not measured separately' + C.reset);
      } else {
        lines.push(label + C.dim + 'no report yet' + C.reset);
      }
    });
  }
  lines.push('');
  lines.push(C.dim + 'Ctrl+C to stop. Full view: ' + safe(SERVER_URL) + C.reset);
  process.stdout.write('\x1b[H\x1b[2J' + lines.join('\n') + '\n');
}

function handle(json) {
  let event;
  try {
    event = JSON.parse(json);
  } catch (err) {
    return;
  }
  if (!event || typeof event !== 'object') return;
  if (event.type === 'connection_status') {
    state.agentConnected = event.connected === true;
    if (!state.agentConnected) clearFigures();
  } else if (event.type === 'system_stats' && event.stats && typeof event.stats === 'object') {
    state.system = event.stats;
  } else if (event.type === 'layer_update' && Array.isArray(event.layers)) {
    event.layers.forEach(function (layer) {
      if (layer && isNumber(layer.layer)) state.layers[layer.layer] = layer;
    });
  }
}

function retry() {
  if (retryPending) return;
  retryPending = true;
  setTimeout(function () {
    retryPending = false;
    connect();
  }, RECONNECT_MS);
}

// KAN-105: a relay running with RELAY_CALLER_AUTH=1 needs its per-launch
// token, read from a 0600 file in a 0700 directory you own. Read again on
// each connect, since a restarted relay has a new token. Never printed.
// Sent only to http://127.0.0.1, the one address the relay binds: "localhost"
// is connected to as 127.0.0.1, because it can resolve to ::1 first, where
// another user could be listening on the same port.
function relayTokenPath() {
  if (process.env.RELAY_TOKEN_FILE !== undefined) return process.env.RELAY_TOKEN_FILE;
  return process.env.HOME ? path.join(process.env.HOME, '.network-monitor', 'relay-token') : '';
}
function readRelayToken() {
  const file = relayTokenPath();
  if (!file || !path.isAbsolute(file) || !process.getuid) return null;
  let fd;
  try {
    const parent = path.dirname(file);
    const canonicalParent = path.join(fs.realpathSync(path.dirname(parent)), path.basename(parent));
    const dir = fs.lstatSync(canonicalParent);
    if (!dir.isDirectory() || dir.isSymbolicLink() || dir.uid !== process.getuid() || (dir.mode & 0o7777) !== 0o700) return null;
    fd = fs.openSync(path.join(canonicalParent, path.basename(file)), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.uid !== process.getuid() || stat.nlink !== 1 || (stat.mode & 0o7777) !== 0o600) return null;
    const bytes = Buffer.alloc(66);
    try {
      let length = 0;
      for (;;) {
        const n = fs.readSync(fd, bytes, length, bytes.length - length, null);
        if (!n) break;
        length += n;
        if (length === bytes.length) break;
      }
      const text = bytes.subarray(0, length).toString('latin1');
      return length === 65 && /^[0-9a-f]{64}\n$/.test(text) ? text.slice(0, 64) : null;
    } finally {
      bytes.fill(0);
    }
  } catch (err) {
    return null;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

// KAN-105 (spec D10): before sending the token, the server must prove it is
// the relay that wrote it: HMAC-SHA256(token, "relay-proof:v1:<nonce>:
// 127.0.0.1:<port>"), bound to the address dialled, so a server on another
// port can't forward the challenge to the real relay. Calls back with
// 'proven', 'not-enabled' (404: the relay needs no token), 'unreachable'
// (no answer) or 'failed' (an answer that isn't the relay's proof).
function proveRelay(url, token, done) {
  const nonce = crypto.randomBytes(32).toString('hex');
  const body = JSON.stringify({ nonce: nonce });
  let finished = false;
  function finish(result) {
    if (finished) return;
    finished = true;
    done(result);
  }
  const req = http.request(
    { host: '127.0.0.1', port: url.port || 80, path: '/api/session/prove', method: 'POST', timeout: 10000,
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) } },
    function (res) {
      if (res.statusCode === 404) { res.resume(); return finish('not-enabled'); }
      if (res.statusCode !== 200) { res.resume(); return finish('failed'); }
      let text = '';
      res.setEncoding('utf8');
      // A reply cut off mid-body must not leave this connect attempt waiting.
      res.on('error', function () { finish('failed'); });
      res.on('aborted', function () { finish('failed'); });
      res.on('close', function () { finish('failed'); });
      res.on('data', function (chunk) { if (text.length < 1024) text += chunk; });
      res.on('end', function () {
        let proof;
        try { proof = JSON.parse(text).proof; } catch (err) { proof = null; }
        if (typeof proof !== 'string' || !/^[0-9a-f]{64}$/.test(proof)) return finish('failed');
        const expected = crypto.createHmac('sha256', token)
          .update('relay-proof:v1:' + nonce + ':127.0.0.1:' + (url.port || '80')).digest('hex');
        finish(crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(proof)) ? 'proven' : 'failed');
      });
    });
  req.on('timeout', function () { req.destroy(); finish('unreachable'); });
  req.on('error', function () { finish('unreachable'); });
  req.end(body);
}

function connect() {
  let url;
  try {
    url = new URL('/api/stream', SERVER_URL);
    if (url.hostname === 'localhost') url.hostname = '127.0.0.1';
  } catch (err) {
    state.problem = 'Not a usable server address: ' + safe(SERVER_URL);
    render();
    return;
  }
  const token = url.protocol === 'http:' && url.hostname === '127.0.0.1' ? readRelayToken() : null;
  if (!token) return openStream(url, null);
  proveRelay(url, token, function (result) {
    if (result === 'proven') return openStream(url, token);
    if (result === 'not-enabled') return openStream(url, null);
    if (result === 'unreachable') {
      state.problem = 'Cannot reach ' + safe(url) + '. Retrying...';
      clearFigures();
      render();
      retry();
      return;
    }
    state.problem = 'The server at ' + safe(SERVER_URL) + ' did not prove it is the relay that wrote ' + safe(relayTokenPath()) + '; not sending the token. Retrying...';
    clearFigures();
    render();
    retry();
  });
}

function openStream(url, token) {
  const client = url.protocol === 'https:' ? https : http;
  const headers = { Accept: 'text/event-stream' };
  if (token) headers.Authorization = 'Bearer ' + token;
  const req = client.get(url, { headers: headers }, function (res) {
    if (res.statusCode === 401) {
      state.problem = 'The server needs its relay token: ' + safe(relayTokenPath()) + ' is missing, unsafe or from another relay run. Retrying...';
      clearFigures();
      render();
      res.resume();
      retry();
      return;
    }
    if (res.statusCode !== 200) {
      state.problem = 'The server answered HTTP ' + res.statusCode + ' for ' + safe(url) + '. Retrying...';
      clearFigures();
      render();
      res.resume();
      retry();
      return;
    }
    state.problem = null;
    render();
    res.setEncoding('utf8');
    let buffered = '';
    res.on('data', function (chunk) {
      buffered += chunk;
      let end;
      while ((end = buffered.indexOf('\n\n')) !== -1) {
        const frame = buffered.slice(0, end);
        buffered = buffered.slice(end + 2);
        frame.split('\n').forEach(function (line) {
          if (line.indexOf('data: ') === 0) handle(line.slice(6));
        });
      }
      if (buffered.length > MAX_BUFFERED) buffered = '';
      render();
    });
    res.on('end', function () {
      state.problem = 'The stream from ' + safe(SERVER_URL) + ' ended. Reconnecting...';
      clearFigures();
      render();
      retry();
    });
  });
  req.on('error', function (err) {
    state.problem = 'Cannot reach ' + safe(url) + ': ' + safe(err && err.message) + '. Retrying...';
    clearFigures();
    render();
    retry();
  });
}

setInterval(render, 1000);
render();
connect();
`;
}
