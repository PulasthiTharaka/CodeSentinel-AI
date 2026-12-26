import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { expect, it } from 'vitest';
import { defaultSteps, LoadStepSchema, renderK6Script } from '../src/services/k6Generator.js';
import { assertRunnableTarget } from '../src/services/k6Runner.js';

it('renders hostile values as inert strings in a script that parses', () => {
  const evil = "x'\"`${globalThis.pwned=1}`\u2028*/";
  const script = renderK6Script({ targetUrl: 'http://localhost:3000/', vus: 5, durationSec: 30, rampUpSec: 5 },
    [{ name: evil, method: 'POST', path: '/a', body: evil, expectedStatuses: [200], weight: 1, requiresAuth: true }]);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cs-k6-'));
  try {
    fs.writeFileSync(path.join(dir, 't.mjs'), script);
    execFileSync(process.execPath, ['--check', path.join(dir, 't.mjs')]);
  } finally {
    fs.rmSync(dir, { recursive: true });
  }
  const steps = new Function(`return ${script.match(/const STEPS = (\[[\s\S]*?\n\]);/)![1]}`)();
  expect(steps[0].name).toBe(evil);
  expect((globalThis as { pwned?: number }).pwned).toBeUndefined();
});

it('only reads by default', () => {
  const ep = (method: string, p: string) => ({ method, path: p, file: 'a', line: 1, authHint: false });
  expect(defaultSteps([ep('DELETE', '/a'), ep('GET', '/b/:id')]).map((s) => `${s.method} ${s.path}`)).toEqual(['GET /b/1']);
  expect(defaultSteps([])).toHaveLength(1);
});

it('limits targets to the allowlist, and paths to the target host', () => {
  expect(() => assertRunnableTarget('http://localhost:3000')).not.toThrow();
  for (const u of ['http://169.254.169.254/', 'https://example.com', 'http://localhost.evil.io', 'http://localhost@evil.io']) expect(() => assertRunnableTarget(u)).toThrow(/may only/);
  const step = { name: 'a', method: 'GET', body: null, expectedStatuses: [200], weight: 1, requiresAuth: false };
  expect(LoadStepSchema.safeParse({ ...step, path: '/ok?x=1' }).success).toBe(true);
  for (const p of ['@evil.io', '//evil.io', 'x', '.evil.io']) expect(LoadStepSchema.safeParse({ ...step, path: p }).success).toBe(false);
});
