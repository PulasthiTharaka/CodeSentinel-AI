import { constants } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { config } from '../config.js';
import { HttpError } from '../utils/errors.js';
import { isIgnoredDir, sizeLimit, skipReason, type SkipLog } from './fileFilter.js';

const within = (parent: string, child: string) => { const rel = path.relative(parent, child); return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel)); };

/** Check a folder path typed by the user. Callers must have made sure that local scans are allowed. */
export async function resolveLocalFolder(input: string): Promise<string> {
  const bad = (message: string) => new HttpError(400, message, 'bad_path');
  const text = input.trim().replace(/^"(.*)"$/, '$1');
  // Opening \\server\share would send this user's Windows sign-in to that server.
  if (/^[\\/]{2}/.test(text)) throw bad('Network paths are not supported. Use a folder on this computer.');
  if (!text || text.includes('\0') || !path.isAbsolute(text) || (process.platform === 'win32' && !/^[a-z]:[\\/]/i.test(text))) throw bad('Enter the full path of a folder, such as D:\\Projects\\MyApp.');
  let real: string;
  try {
    real = await fs.realpath(text);
    if (!(await fs.stat(real)).isDirectory()) throw bad('That path is a file. Enter the folder that holds the project.');
  } catch (err) {
    if (err instanceof HttpError) throw err;
    throw bad('That folder was not found, or it cannot be opened.');
  }
  if (/^[\\/]{2}/.test(real)) throw bad('Network paths are not supported. Use a folder on this computer.');
  if (path.parse(real).root === real) throw bad('Choose a project folder, not a whole drive.');
  // Windows may know the temporary folder by a short name such as USERNA~1, so compare real paths.
  const scans = await fs.realpath(config.scanRoot).catch(() => config.scanRoot);
  if (within(real, scans) || within(scans, real)) throw bad('That folder holds the temporary scan files. Choose a project folder.');
  return real;
}

/**
 * Copy the files a scan needs into the scan folder. The original is only ever read, and the
 * later steps, including the clean-up, never see its path.
 */
export async function copyLocalFolder(source: string, dest: string, skipped: SkipLog, signal: AbortSignal, onProgress?: (copied: number) => void): Promise<number> {
  let copied = 0;
  let bytes = 0;
  let entries = 0;
  const walk = async (dir: string): Promise<void> => {
    let list;
    try {
      list = await fs.readdir(dir, { withFileTypes: true });
    } catch (err) {
      if (dir === source) throw err;
      skipped.add('Folders without permission', 0, 1);
      return;
    }
    for (const entry of list) {
      if (signal.aborted) throw new Error('aborted');
      if (++entries > config.maxZipEntries) throw new HttpError(413, 'The folder has too many entries. Choose a single project.', 'too_many_entries');
      const full = path.join(dir, entry.name);
      const rel = path.relative(source, full).split(path.sep).join('/');
      if (entry.isSymbolicLink()) { skipped.add('Symbolic links'); continue; }
      if (entry.isDirectory()) {
        // Never opened, so only the folder itself is counted.
        if (isIgnoredDir(entry.name)) skipped.add(`${entry.name.toLowerCase()} folder`, 0, 1);
        else await walk(full);
        continue;
      }
      if (!entry.isFile()) continue;
      const reason = skipReason(rel);
      if (reason) { skipped.add(reason); continue; }
      try {
        const { size } = await fs.stat(full);
        if (size > sizeLimit(rel)) { skipped.miss('Files over 1 MB', rel); continue; }
        if (copied >= config.maxFiles) throw new HttpError(413, `The project has more than ${config.maxFiles.toLocaleString('en')} source files.`, 'too_many_files');
        bytes += size;
        if (bytes > config.maxExtractedBytes) throw new HttpError(413, 'The project has too much source code for one scan.', 'too_large');
        const target = path.join(dest, rel);
        await fs.mkdir(path.dirname(target), { recursive: true });
        await fs.copyFile(full, target, constants.COPYFILE_EXCL);
        // Copies keep the read-only flag on Windows, which would block their removal.
        await fs.chmod(target, 0o600);
      } catch (err) {
        if (err instanceof HttpError) throw err;
        if (!['EACCES', 'EPERM', 'EBUSY', 'ENOENT'].includes((err as NodeJS.ErrnoException).code ?? '')) throw err;
        skipped.miss('Files without permission', rel);
        continue;
      }
      if (++copied % 100 === 0) onProgress?.(copied);
    }
  };
  await walk(source);
  return copied;
}
