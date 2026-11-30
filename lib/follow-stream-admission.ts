import { Admission } from './agent-admission';
import { FOLLOW_LIMITS } from './types';

export class FollowAdmission extends Admission {
  constructor() {
    super({ maxInFlight: 4, reservationBytes: FOLLOW_LIMITS.lineBytes });
  }
}

declare global {
  var __followStreamAdmission: FollowAdmission | undefined;
}

export function getFollowAdmission(): FollowAdmission {
  return globalThis.__followStreamAdmission ??= new FollowAdmission();
}
