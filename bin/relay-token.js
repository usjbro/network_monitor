'use strict';
// KAN-105 (spec D4): how the local command-line clients find and read the
// relay's per-launch token. The checks match lib/agent-auth.ts
// readAgentToken: a current-UID 0700 parent, a 0600 regular file with one
// link, no symlink, exactly 64 lowercase hex characters plus "\n".
// Never print the token, and never put it in an error message.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

function resolveRelayTokenPath(env = process.env) {
  if (env.RELAY_TOKEN_FILE !== undefined) return env.RELAY_TOKEN_FILE;
  return env.HOME ? path.join(env.HOME, '.network-monitor', 'relay-token') : '';
}

/**
 * `{ ok: true, token }`, or `{ ok: false, reason }` where reason is
 * 'missing' (no file: the relay may be running without RELAY_CALLER_AUTH)
 * or 'unsafe' (a file that fails the checks, or an unusable path).
 */
function readRelayToken(file = resolveRelayTokenPath()) {
  if (!file || !path.isAbsolute(file) || !process.getuid) return { ok: false, reason: 'unsafe' };
  try {
    fs.lstatSync(file);
  } catch (err) {
    return { ok: false, reason: err && err.code === 'ENOENT' ? 'missing' : 'unsafe' };
  }
  let fd;
  try {
    const parent = path.dirname(file);
    const canonicalParent = path.join(fs.realpathSync(path.dirname(parent)), path.basename(parent));
    const dir = fs.lstatSync(canonicalParent);
    if (!dir.isDirectory() || dir.isSymbolicLink() || dir.uid !== process.getuid() || (dir.mode & 0o7777) !== 0o700) {
      return { ok: false, reason: 'unsafe' };
    }
    fd = fs.openSync(path.join(canonicalParent, path.basename(file)), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.uid !== process.getuid() || stat.nlink !== 1 || (stat.mode & 0o7777) !== 0o600) {
      return { ok: false, reason: 'unsafe' };
    }
    const bytes = Buffer.alloc(66);
    let length = 0;
    try {
      for (;;) {
        const n = fs.readSync(fd, bytes, length, bytes.length - length, null);
        if (!n) break;
        length += n;
        if (length === bytes.length) break;
      }
      const text = bytes.subarray(0, length).toString('latin1');
      if (length !== 65 || !/^[0-9a-f]{64}\n$/.test(text)) return { ok: false, reason: 'unsafe' };
      return { ok: true, token: text.slice(0, 64) };
    } finally {
      bytes.fill(0);
    }
  } catch {
    return { ok: false, reason: 'unsafe' };
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

/**
 * The relay base URL to use, with "localhost" pinned to 127.0.0.1, and
 * whether the relay token may go there. The relay binds only 127.0.0.1;
 * "localhost" can resolve to ::1 first, where another user could listen on
 * the same port and collect the token.
 */
/** `value` without trailing slashes; a loop, so no regex can backtrack. */
function trimTrailingSlashes(value) {
  let end = value.length;
  while (end > 0 && value[end - 1] === '/') end--;
  return value.slice(0, end);
}

function relayTarget(relayUrl) {
  let url;
  try {
    url = new URL(relayUrl);
  } catch {
    return { base: trimTrailingSlashes(relayUrl), mayCarryToken: false };
  }
  if (url.hostname === 'localhost') url.hostname = '127.0.0.1';
  const base = trimTrailingSlashes(url.toString());
  return { base, mayCarryToken: url.protocol === 'http:' && url.hostname === '127.0.0.1' };
}

const PROOF = /^[0-9a-f]{64}$/;

/** The HMAC the relay must answer with (spec D10); same as lib/relay-auth/secrets.ts relayProof. */
function expectedProof(token, nonce, authority) {
  return crypto.createHmac('sha256', token).update(`relay-proof:v1:${nonce}:${authority}`).digest('hex');
}

/**
 * Asks the server at `base` (already checked by relayTarget) to prove it is
 * the relay that wrote `token`, before the token is sent anywhere. The proof
 * is bound to the address dialled, so a server elsewhere can't forward the
 * challenge to the real relay. Resolves 'proven', 'not-enabled' (404: the
 * relay runs without RELAY_CALLER_AUTH, so no token is needed), 'unreachable'
 * (no answer: not running, or still compiling the route under `next dev`) or
 * 'failed' (an answer that isn't the relay's proof).
 */
async function proveRelay(base, token, { fetchImpl = fetch, timeoutMs = 10_000 } = {}) {
  const url = new URL(base);
  const authority = `127.0.0.1:${url.port || '80'}`;
  const nonce = crypto.randomBytes(32).toString('hex');
  let response;
  try {
    response = await fetchImpl(`${base}/api/session/prove`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ nonce }),
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch {
    return 'unreachable';
  }
  if (response.status === 404) return 'not-enabled';
  if (response.status !== 200) return 'failed';
  let proof;
  try {
    proof = (await response.json()).proof;
  } catch {
    return 'failed';
  }
  if (typeof proof !== 'string' || !PROOF.test(proof)) return 'failed';
  const expected = Buffer.from(expectedProof(token, nonce, authority), 'latin1');
  return crypto.timingSafeEqual(expected, Buffer.from(proof, 'latin1')) ? 'proven' : 'failed';
}

module.exports = { resolveRelayTokenPath, readRelayToken, relayTarget, proveRelay, expectedProof };
