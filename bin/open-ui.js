#!/usr/bin/env node
'use strict';
// KAN-105 (spec D3): `npm run open` signs this computer's browser in to a
// relay running with RELAY_CALLER_AUTH=1. It reads the relay token file,
// asks the relay for a one-time code, and opens the UI with the code in the
// URL fragment (never sent in a request line). It prints neither the token,
// the code nor the URL.
const { spawn } = require('node:child_process');
const { readRelayToken, resolveRelayTokenPath } = require('./relay-token');

const CODE = /^[0-9a-f]{64}$/;

function defaultOpener(url, platform = process.platform) {
  const command = platform === 'darwin' ? 'open' : 'xdg-open';
  // No shell: the URL is one argument.
  const child = spawn(command, [url], { stdio: 'ignore', detached: true });
  child.on('error', () => {});
  child.unref();
}

/**
 * Returns the exit code. `out`/`err` take whole lines; `opener` gets the
 * URL to open.
 */
async function openUi({
  relayUrl = process.env.OSI_INSPECT_RELAY_URL || 'http://127.0.0.1:3000',
  tokenFile = resolveRelayTokenPath(),
  opener = defaultOpener,
  fetchImpl = fetch,
  out = (line) => process.stdout.write(line + '\n'),
  err = (line) => process.stderr.write(line + '\n'),
} = {}) {
  const base = relayUrl.replace(/\/+$/, '');
  const read = readRelayToken(tokenFile);
  if (!read.ok) {
    err(
      read.reason === 'missing'
        ? `open-ui: no relay token file at ${tokenFile}. Is the relay running with RELAY_CALLER_AUTH=1?`
        : `open-ui: relay token file ${tokenFile} is missing or unsafe (it must be 0600 in a 0700 directory you own).`,
    );
    return 1;
  }

  let response;
  try {
    response = await fetchImpl(`${base}/api/session/bootstrap`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${read.token}` },
      signal: AbortSignal.timeout(5000),
    });
  } catch {
    err(`open-ui: could not reach the relay at ${base}.`);
    return 1;
  }
  if (response.status === 404) {
    err('open-ui: the relay is not running with RELAY_CALLER_AUTH=1; open it in your browser directly.');
    return 1;
  }
  if (response.status === 401) {
    err(`open-ui: the relay rejected the token in ${tokenFile}. Was the relay restarted with a different RELAY_TOKEN_FILE?`);
    return 1;
  }
  if (!response.ok) {
    err(`open-ui: the relay answered HTTP ${response.status}.`);
    return 1;
  }
  let code;
  try {
    code = (await response.json()).code;
  } catch {
    code = undefined;
  }
  if (typeof code !== 'string' || !CODE.test(code)) {
    err('open-ui: the relay sent an unexpected reply.');
    return 1;
  }

  try {
    opener(`${base}/#auth=${code}`);
  } catch {
    err('open-ui: could not start a browser.');
    return 1;
  }
  out('Opened the Network Monitor UI.');
  return 0;
}

if (require.main === module) {
  openUi().then((code) => {
    process.exitCode = code;
  });
}

module.exports = { openUi, defaultOpener };
