// KAN-327 stage 3: the capture files the agent finalized in this agent
// session, as the relay saw them on its own agent connection. The handover
// route takes a file's path, size and hash only from here: the browser
// names a recording by runId and segment, never by path.
import { mapCaptureFileFinalizedEvent } from '../agent-mapping';
import type { CaptureFileFinalized } from '../types';

/** At most this many finalized files are remembered, oldest dropped first. */
export const MAX_FINALIZED = 256;

const RUN_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const MAX_SEGMENT = 0xffff_ffff;

/**
 * `<runId>-<segment>`: the query process's recording name (the same rules
 * as capture-agent/query-service/src/catalog/names.rs), or null.
 */
export function recordingId(runId: unknown, segment: unknown): string | null {
  if (typeof runId !== 'string' || !RUN_ID.test(runId)) return null;
  if (typeof segment !== 'number' || !Number.isInteger(segment) || segment < 0 || segment > MAX_SEGMENT) return null;
  return `${runId}-${segment}`;
}

export class FinalizedFiles {
  private files = new Map<string, CaptureFileFinalized>();

  /** Remembers one `capture_file_finalized` event; ignores a malformed one. */
  record(event: unknown): void {
    let file: CaptureFileFinalized;
    try {
      file = mapCaptureFileFinalizedEvent(event);
    } catch {
      return;
    }
    const id = recordingId(file.runId, file.segment);
    if (!id) return;
    // A repeat moves to the newest end.
    this.files.delete(id);
    this.files.set(id, file);
    while (this.files.size > MAX_FINALIZED) {
      const oldest = this.files.keys().next().value as string;
      this.files.delete(oldest);
    }
  }

  get(id: string): CaptureFileFinalized | undefined {
    return this.files.get(id);
  }

  size(): number {
    return this.files.size;
  }

  clear(): void {
    this.files.clear();
  }
}
