#!/usr/bin/env node
'use strict';
// KAN-105 (spec D3): `npm run open` signs this computer's browser in to a
// relay running with RELAY_CALLER_AUTH=1. It reads the relay token file,
// asks the relay for a one-time code, and opens the UI with the code in the
// URL fragment (never sent in a request line). It prints neither the token,
// the code nor the URL.
const { spawn } = require('node:child_process');
const { proveRelay, readRelayToken, relayTarget, resolveRelayTokenPath } = require('./relay-token');

const CODE = /^[0-9a-f]{64}$/;

/**
 * Resolves once `open`/`xdg-open` has handed the URL to a browser; rejects if
 * it can't start or exits with an error (no browser, no display). Both tools
 * normally exit as soon as the browser has the URL; one that keeps running
 * past OPENER_WAIT_MS is taken as having worked.
 */
const OPENER_WAIT_MS = 10_000;
function defaultOpener(url, platform = process.platform, spawnImpl = spawn) {
  const command = platform === 'darwin' ? 'open' : 'xdg-open';
  return new Promise((resolve, reject) => {
    // No shell: the URL is one argument.
    const child = spawnImpl(command, [url], { stdio: 'ignore', detached: true });
    const timer = setTimeout(() => {
      child.unref();
      resolve();
    }, OPENER_WAIT_MS);
    timer.unref();
    child.once('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.once('exit', (code, signal) => {
      clearTimeout(timer);
      // Ended by a signal (for example a foreground browser that was closed):
      // the URL was handed over, so that isn't a failure to open it.
      if (code === 0 || (code === null && signal)) resolve();
      else reject(new Error(`${command} exited with ${code}`));
    });
  });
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
  const { base, mayCarryToken } = relayTarget(relayUrl);
  if (!mayCarryToken) {
    err(`open-ui: ${base} is not http://127.0.0.1; the relay token is only sent to the relay's own loopback address.`);
    return 1;
  }
  const read = readRelayToken(tokenFile);
  if (!read.ok) {
    err(
      read.reason === 'missing'
        ? `open-ui: no relay token file at ${tokenFile}. Is the relay running with RELAY_CALLER_AUTH=1?`
        : `open-ui: relay token file ${tokenFile} is missing or unsafe (it must be 0600 in a 0700 directory you own).`,
    );
    return 1;
  }

  // Spec D10: the token goes only to a server that proves it is the relay.
  const proven = await proveRelay(base, read.token, { fetchImpl });
  if (proven === 'not-enabled') {
    err('open-ui: the relay is not running with RELAY_CALLER_AUTH=1; open it in your browser directly.');
    return 1;
  }
  if (proven === 'unreachable') {
    err(`open-ui: could not reach the relay at ${base}.`);
    return 1;
  }
  if (proven !== 'proven') {
    err(`open-ui: the server at ${base} did not prove it is the relay that wrote ${tokenFile}; the token was not sent. Is the relay on another port?`);
    return 1;
  }

  let response;
  try {
    response = await fetchImpl(`${base}/api/session/bootstrap`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${read.token}` },
      redirect: 'error',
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
    await opener(`${base}/#auth=${code}`);
  } catch {
    err(`open-ui: could not start a browser (${process.platform === 'darwin' ? 'open' : 'xdg-open'}). Run it again once one is available.`);
    return 1;
  }
  out('Opened the Network Monitor UI.');
  return 0;
}

if (require.main === module) {
  openUi().then(
    (code) => {
      process.exitCode = code;
    },
    () => {
      process.stderr.write('open-ui: unexpected failure.\n');
      process.exitCode = 1;
    },
  );
}

module.exports = { openUi, defaultOpener };
