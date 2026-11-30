import type { NextApiRequest, NextApiResponse } from 'next';
import { buildFollowStreamResponse } from '@/lib/follow-stream-response';

export const config = { runtime: 'nodejs', api: { bodyParser: false } };

export default function handler(req: NextApiRequest, res: NextApiResponse): Promise<void> {
  return buildFollowStreamResponse(req, res);
}
