import { randomBytes } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import yazl from 'yazl';
import { SkipLog } from '../src/services/fileFilter.js';
import { extractZip, safeJoin } from '../src/services/zipExtractor.js';

let dir: string;
beforeEach(async () => { dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cs-zip-')); });
afterEach(() => fs.rm(dir, { recursive: true, force: true }));

async function makeZip(entries: Record<string, string | Buffer>, opts: { mode?: number; rename?: [string, string] } = {}) {
  const zip = new yazl.ZipFile();
  for (const [name, data] of Object.entries(entries)) zip.addBuffer(Buffer.from(data as string), name, { mode: opts.mode ?? 0o100644 });
  zip.end();
  const file = path.join(dir, 'in.zip');
  await pipeline(zip.outputStream, createWriteStream(file));
  if (opts.rename) {
    // yazl refuses hostile names, so patch the bytes with a name of equal length.
    const [from, to] = opts.rename;
    expect(from.length).toBe(to.length);
    await fs.writeFile(file, Buffer.from((await fs.readFile(file)).toString('latin1').replaceAll(from, to), 'latin1'));
  }
  const dest = path.join(dir, 'out');
  await fs.mkdir(dest);
  return { file, dest };
}

describe('safeJoin', () => {
  it.each(['../evil.js', 'a/../../evil.js', '/etc/passwd', 'C:/x.js', '..\\evil.js', 'a\\..\\..\\b.js', 'x.js:stream', 'con.js', 'a/ /b.js', 'a\0.js', ''])(
    'rejects %j', (name) => { expect(() => safeJoin('/tmp/root', name)).toThrow(/unsafe/); });
  it('accepts nested paths', () => {
    expect(safeJoin('/tmp/root', 'src/a..b/[id].ts')).toBe(path.resolve('/tmp/root/src/a..b/[id].ts'));
  });
});

describe('extractZip', () => {
  it('keeps source and drops ignored content', async () => {
    const { file, dest } = await makeZip({ 'p/src/a.ts': 'x', 'p/package.json': '{}', 'p/package-lock.json': '{}', 'p/node_modules/m/i.js': 'x', 'p/logo.png': 'x', 'p/.gitleaks.toml': 'x' });
    expect(await extractZip(file, dest)).toEqual({ extracted: 3, ignored: 3 });
    expect((await fs.readdir(path.join(dest, 'p'))).sort()).toEqual(['package-lock.json', 'package.json', 'src']);
  });
  it('blocks zip-slip and writes nothing outside', async () => {
    const { file, dest } = await makeZip({ 'aa/evil.js': 'pwned' }, { rename: ['aa/evil.js', '../evil.js'] });
    await expect(extractZip(file, dest)).rejects.toMatchObject({ code: 'zip_slip' });
    await expect(fs.access(path.join(dir, 'evil.js'))).rejects.toThrow();
  });
  it('blocks backslash traversal', async () => {
    const { file, dest } = await makeZip({ 'aa/evil.js': 'pwned' }, { rename: ['aa/evil.js', '..\\evil.js'] });
    await expect(extractZip(file, dest)).rejects.toMatchObject({ code: 'zip_slip' });
  });
  it('skips symlinks', async () => {
    const { file, dest } = await makeZip({ 'link.js': '/etc/passwd' }, { mode: 0o120777 });
    expect(await extractZip(file, dest)).toEqual({ extracted: 0, ignored: 1 });
  });
  it('stops at the extracted size limit', async () => {
    const { file, dest } = await makeZip({ 'a.js': Buffer.alloc(900_000, 97), 'b.js': Buffer.alloc(900_000, 97), 'c.js': Buffer.alloc(900_000, 97) });
    await expect(extractZip(file, dest)).rejects.toMatchObject({ code: 'zip_bomb' });
  });
  it('stops when all files together exceed the limit, although each one is normal', async () => {
    const text = () => randomBytes(450_000).toString('hex');
    const { file, dest } = await makeZip({ 'a.js': text(), 'b.js': text(), 'c.js': text() });
    await expect(extractZip(file, dest)).rejects.toMatchObject({ code: 'zip_bomb' });
  });
  it('counts what it leaves out, and marks code it could not read', async () => {
    const { file, dest } = await makeZip({ 'a.js': 'x', 'node_modules/m/i.js': 'x', 'node_modules/m/aux.js': 'x', 'logo.png': 'x', 'app.log': 'x', 'bin/tool.js': 'x', 'big.js': randomBytes(600_000).toString('hex') });
    const skipped = new SkipLog();
    await extractZip(file, dest, undefined, undefined, skipped);
    expect(skipped.list()).toEqual(expect.arrayContaining([
      { reason: 'node_modules folder', files: 2, folders: 0 }, { reason: 'bin folder', files: 1, folders: 0 }, { reason: 'Logs', files: 1, folders: 0 },
      { reason: 'Images, fonts and media', files: 1, folders: 0 }, { reason: 'Files over 1 MB', files: 1, folders: 0 },
    ]));
    expect(skipped).toMatchObject({ files: 6, missedSource: 1 });
  });
  it('rejects files that are not archives', async () => {
    const file = path.join(dir, 'x.zip');
    await fs.writeFile(file, 'not a zip');
    await expect(extractZip(file, dir)).rejects.toMatchObject({ code: 'bad_zip' });
  });
});
