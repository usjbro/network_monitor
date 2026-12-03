// KAN-105 (spec D1, D5): where the relay token and proxy secret live, and
// how the relay writes its per-launch token. Reading either file uses
// readAgentToken (lib/agent-auth.ts), whose checks are exactly the ones
// wanted here: current-UID 0700 parent, 0600 regular file, no symlink, one
// link, 64 lowercase hex characters plus "\n".
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const TOKEN = /^[0-9a-f]{64}$/;

function invalid(): Error {
  // Never the path or the token: callers log the path themselves.
  return new Error('unsafe or unavailable relay credential');
}

function resolveUnderHome(value: string | undefined, variable: string, name: string): string {
  if (value === undefined && !process.env.HOME) throw new Error(`${variable} is unset and HOME is unavailable`);
  const resolved = value ?? path.join(process.env.HOME!, '.network-monitor', name);
  if (!path.isAbsolute(resolved)) throw new Error(`${variable} must be an absolute path`);
  return resolved;
}

export function resolveRelayTokenPath(env: Readonly<Record<string, string | undefined>> = process.env): string {
  return resolveUnderHome(env.RELAY_TOKEN_FILE, 'RELAY_TOKEN_FILE', 'relay-token');
}

export function resolveProxySecretPath(env: Readonly<Record<string, string | undefined>> = process.env): string {
  return resolveUnderHome(env.RELAY_PROXY_SECRET_FILE, 'RELAY_PROXY_SECRET_FILE', 'relay-proxy-secret');
}

/** The parent, created 0700 if missing, then checked as readAgentToken does. */
function privateParent(file: string): string {
  const parent = path.dirname(file);
  try {
    fs.mkdirSync(parent, { mode: 0o700 });
    fs.chmodSync(parent, 0o700); // mkdir's mode is filtered by the umask
  } catch (err) {
    // Another process (the agent, a second relay) may create it first.
    if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;
  }
  const canonical = path.join(fs.realpathSync(path.dirname(parent)), path.basename(parent));
  const dir = fs.lstatSync(canonical);
  if (!dir.isDirectory() || dir.isSymbolicLink() || dir.uid !== process.getuid!() || (dir.mode & 0o7777) !== 0o700) {
    throw invalid();
  }
  return canonical;
}

/**
 * Writes `token` and "\n" to `file` as 0600, atomically: a temporary file in
 * the same directory, created exclusively without following links, fsynced,
 * then renamed over `file`. A symlink at `file` is replaced, not followed.
 */
export function writeRelayToken(file: string, token: string): void {
  if (!TOKEN.test(token) || !path.isAbsolute(file) || !process.getuid) throw invalid();
  let temp: string | null = null;
  try {
    const parent = privateParent(file);
    const target = path.join(parent, path.basename(file));
    temp = `${target}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    const fd = fs.openSync(
      temp,
      fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW,
      0o600,
    );
    try {
      fs.fchmodSync(fd, 0o600);
      fs.writeSync(fd, token + '\n');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(temp, target);
    temp = null;
  } catch {
    throw invalid();
  } finally {
    if (temp) fs.rmSync(temp, { force: true });
  }
}
