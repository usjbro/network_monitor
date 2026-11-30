import { isDirectLoopbackAccess } from './mtls-gate';

/** Follow content requires direct loopback access or a verified proxy request. */
export function isStreamContentAllowed(request: Request): boolean {
  if (isDirectLoopbackAccess(request)) return true;
  return request.headers.get('x-mtls-verified') === 'true';
}
