import { createWriteStream } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { Transform, type Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import yauzl from 'yauzl';
import { config } from '../config.js';
import { HttpError } from '../utils/errors.js';
import { sizeLimit, skipReason, SkipLog } from './fileFilter.js';

const WINDOWS_RESERVED = /^(con|prn|aux|nul|com\d|lpt\d)(\.|$)/i;

/**
 * Resolve an archive entry under `root`, or throw. Rejects absolute paths, drive letters,
 * `..` segments, NTFS streams and device names, then confirms containment after resolution.
 */
export function safeJoin(root: string, entryName: string): string {
  const unsafe = () => new HttpError(400, 'The archive contains an unsafe file path and was rejected.', 'zip_slip');
  if (!entryName || entryName.includes('\0')) throw unsafe();
  const normalized = entryName.replace(/\\/g, '/');
  if (normalized.startsWith('/') || normalized.includes(':')) throw unsafe();
  const segments = normalized.split('/').filter((s) => s !== '' && s !== '.');
  if (!segments.length || segments.some((s) => s === '..' || WINDOWS_RESERVED.test(s) || /[. ]$/.test(s))) throw unsafe();
  const base = path.resolve(root);
  const target = path.resolve(base, ...segments);
  if (!target.startsWith(base + path.sep)) throw unsafe();
  return target;
}

const isSymlink = (entry: yauzl.Entry): boolean => ((entry.externalFileAttributes >>> 16) & 0o170000) === 0o120000;

export interface ExtractStats {
  extracted: number;
  ignored: number;
}

/** Extract only files the audit needs, enforcing limits on bytes actually written. */
export async function extractZip(zipPath: string, dest: string, signal?: AbortSignal, onProgress?: (seen: number, total: number) => void, skipped = new SkipLog()): Promise<ExtractStats> {
  const zip = await new Promise<yauzl.ZipFile>((resolve, reject) => {
    yauzl.open(zipPath, { lazyEntries: true, autoClose: false, validateEntrySizes: true }, (err, z) =>
      err || !z ? reject(new HttpError(400, 'The file is not a valid ZIP archive.', 'bad_zip')) : resolve(z));
  });
  const stats: ExtractStats = { extracted: 0, ignored: 0 };
  let written = 0;
  let seen = 0;
  const zipSize = (await fs.stat(zipPath)).size;
  const bomb = () => new HttpError(413, 'The archive is too large once extracted.', 'zip_bomb');

  const handle = async (entry: yauzl.Entry): Promise<void> => {
    const name = entry.fileName.replace(/\\/g, '/');
    if (name.endsWith('/')) return;
    let target: string;
    try {
      target = safeJoin(dest, name);
    } catch (err) {
      // A package may hold a file such as aux.js. It is never written, so only real escape attempts end the scan.
      if (/^\/|:|(?:^|\/)\.\.(?:\/|$)/.test(name) || skipReason(name) === null) throw err;
      stats.ignored++;
      skipped.add(skipReason(name)!);
      return;
    }
    const reason = isSymlink(entry) ? 'Symbolic links' : skipReason(name) ?? (entry.uncompressedSize > sizeLimit(name) ? 'Files over 1 MB' : entry.isEncrypted() ? 'Encrypted files' : null);
    if (reason) {
      stats.ignored++;
      if (/^(?:Files over|Encrypted)/.test(reason)) skipped.miss(reason, name);
      else skipped.add(reason);
      return;
    }
    // Small files can shrink a lot, so only judge entries large enough to matter.
    if (entry.uncompressedSize > 512 * 1024 && entry.uncompressedSize > entry.compressedSize * config.maxZipRatio * 5) throw bomb();
    if (stats.extracted >= config.maxFiles) {
      throw new HttpError(413, `The project has more than ${config.maxFiles} source files.`, 'too_many_files');
    }
    const stream = await new Promise<Readable>((resolve, reject) =>
      zip.openReadStream(entry, (err, s) => (err || !s ? reject(err ?? new Error('No stream')) : resolve(s))));
    const limiter = new Transform({
      transform(chunk: Buffer, _enc, cb) {
        written += chunk.length;
        if (written > config.maxExtractedBytes || (written > 20 * 1024 * 1024 && written > zipSize * config.maxZipRatio)) cb(bomb());
        else cb(null, chunk);
      },
    });
    await fs.mkdir(path.dirname(target), { recursive: true });
    try {
      // `wx` never follows or overwrites an existing file.
      await pipeline(stream, limiter, createWriteStream(target, { flags: 'wx', mode: 0o600 }));
      stats.extracted++;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;
      stats.ignored++;
      skipped.add('Duplicate names');
    }
  };

  try {
    if (zip.entryCount > config.maxZipEntries) throw new HttpError(413, 'The archive has too many entries.', 'too_many_entries');
    await new Promise<void>((resolve, reject) => {
      zip.on('entry', (entry: yauzl.Entry) => {
        if (signal?.aborted) return reject(new Error('aborted'));
        if (++seen % 200 === 0) onProgress?.(seen, zip.entryCount);
        handle(entry).then(() => zip.readEntry(), reject);
      });
      zip.on('end', resolve);
      zip.on('error', (err: Error) => reject(
        /invalid relative path|absolute path|invalid characters/.test(err.message)
          ? new HttpError(400, 'The archive contains an unsafe file path and was rejected.', 'zip_slip')
          : new HttpError(400, 'The ZIP archive is corrupt.', 'bad_zip')));
      zip.readEntry();
    });
  } finally {
    zip.close();
  }
  return stats;
}
