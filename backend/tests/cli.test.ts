import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, expect, it } from 'vitest';

let dir = '';
beforeAll(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cs-cli-'));
  await fs.mkdir(path.join(dir, 'tmp'));
  for (const [file, content] of Object.entries({
    'bad app/server/index.js': "const { exec } = require('child_process');\nconst db = require('./db');\nmodule.exports = (req, res) => {\n  db.query(`SELECT * FROM users WHERE id = ${req.query.id}`);\n  exec(`ls ${req.query.dir}`);\n};\n",
    'good/src/add.ts': 'export const add = (a: number, b: number): number => a + b;\n',
  })) {
    await fs.mkdir(path.dirname(path.join(dir, file)), { recursive: true });
    await fs.writeFile(path.join(dir, file), content);
  }
});
afterAll(() => fs.rm(dir, { recursive: true, force: true }));

const backend = path.resolve(import.meta.dirname, '..');
const run = (...args: string[]) => new Promise<{ code: number | null; out: string; err: string }>((resolve) => {
  const child = spawn(process.execPath, [path.join(backend, 'node_modules/tsx/dist/cli.mjs'), path.join(backend, 'cli/scan.ts'), ...args], { cwd: backend, env: { ...process.env, INIT_CWD: dir, TEMP: path.join(dir, 'tmp'), TMP: path.join(dir, 'tmp'), TMPDIR: path.join(dir, 'tmp') } });
  let [out, err] = ['', ''];
  child.stdout.on('data', (d) => { out += d; });
  child.stderr.on('data', (d) => { err += d; });
  child.on('close', (code) => resolve({ code, out, err }));
});

it('scans a folder, writes the reports and fails on critical findings', async () => {
  const [bad, good, missing, wrong] = await Promise.all([run('bad app', '--out', 'r1'), run('good', '--out', 'r2'), run('nowhere'), run('good', '--fail-on', 'x')]);
  expect(bad.code).toBe(1);
  expect(bad.out).toMatch(/Critical\s+[1-9]/);
  expect(bad.out).toContain('Failed:');
  expect((await fs.readdir(path.join(dir, 'r1'))).sort()).toEqual(expect.arrayContaining(['codesentinel.json', 'codesentinel.sarif', 'codesentinel.xlsx']));
  expect(JSON.parse(await fs.readFile(path.join(dir, 'r1/codesentinel.sarif'), 'utf8'))).toMatchObject({ version: '2.1.0' });
  expect((await fs.readFile(path.join(dir, 'r1/codesentinel.xlsx'))).subarray(0, 2).toString()).toBe('PK');
  expect(good.code).toBe(0);
  expect([missing.code, wrong.code]).toEqual([2, 2]);
  expect(missing.err).toContain('There is no folder');

  // With a baseline only new problems count.
  const same = await run('bad app', '--out', 'r3', '--baseline', 'r1/codesentinel.json', '--fail-on', 'high');
  expect(same.out).toContain('0 new, 0 fixed');
  expect(same.code).toBe(0);
  // The copied code is gone. The folder itself shows that the scan used it.
  expect(await fs.readdir(path.join(dir, 'tmp/codesentinel/scans'))).toEqual([]);
}, 60_000);
