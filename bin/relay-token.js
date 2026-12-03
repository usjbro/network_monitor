'use strict';
// KAN-105 (spec D4): how the local command-line clients find and read the
// relay's per-launch token. The checks match lib/agent-auth.ts
// readAgentToken: a current-UID 0700 parent, a 0600 regular file with one
// link, no symlink, exactly 64 lowercase hex characters plus "\n".
// Never print the token, and never put it in an error message.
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

module.exports = { resolveRelayTokenPath, readRelayToken, relayTarget };
