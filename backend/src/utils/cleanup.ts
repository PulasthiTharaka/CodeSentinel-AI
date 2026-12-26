import fs from 'node:fs/promises';
import { rmSync } from 'node:fs';
import path from 'node:path';
import { config } from '../config.js';

const SCAN_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const active = new Set<string>();

function dirFor(scanId: string): string {
  if (!SCAN_ID.test(scanId)) throw new Error('Invalid scan id');
  return path.join(config.scanRoot, scanId);
}

export async function createScanDir(scanId: string): Promise<string> {
  const dir = dirFor(scanId);
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  active.add(dir);
  return dir;
}

export async function removeScanDir(scanId: string): Promise<void> {
  const dir = dirFor(scanId);
  // Retries cover Windows, where antivirus can briefly hold a handle.
  await fs.rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  active.delete(dir);
}

/** Remove directories left behind by a crash, and retry any whose removal failed. */
export async function sweepOrphans(maxAgeMs: number): Promise<number> {
  const names = await fs.readdir(config.scanRoot).catch(() => [] as string[]);
  let removed = 0;
  for (const name of names) {
    if (!SCAN_ID.test(name)) continue;
    const dir = path.join(config.scanRoot, name);
    const stat = await fs.stat(dir).catch(() => null);
    if (!stat || Date.now() - stat.mtimeMs < maxAgeMs) continue;
    await removeScanDir(name).then(() => removed++, () => undefined);
  }
  return removed;
}

/** Synchronous best-effort removal for process shutdown. */
export function removeActiveDirsSync(): void {
  for (const dir of active) {
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
    } catch {
      // The startup sweep picks up anything left.
    }
  }
}
