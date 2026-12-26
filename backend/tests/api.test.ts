import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import yazl from 'yazl';
import { createApp } from '../src/app.js';
import { config } from '../src/config.js';
import type { ScanResult } from '../src/types.js';
import { fullStack } from './fixtures/fullStack.js';

const askAi = vi.hoisted(() => vi.fn());
vi.mock('../src/services/aiProvider.js', async (original) => ({
  ...(await original<typeof import('../src/services/aiProvider.js')>()),
  askAi,
}));
// No network in tests; the npm layer is exercised separately.
vi.mock('../src/services/depAudit.js', () => ({
  auditDependencies: async () => ({ findings: [], resolved: [], status: { id: 'npm-audit', label: 'npm audit', state: 'skipped', message: '' } }),
}));

const app = createApp();
const agent = () => request(app);
const VULN = "import jwt from 'x';\nconst s = process.env.JWT_SECRET || 'devsecret';\napp.get('/users/:id', (req, res) => {\n  db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);\n});\n";
const leftovers = () => fs.readdir(config.scanRoot).catch(() => [] as string[]);

async function finish(id: string): Promise<{ state: string; result: ScanResult; error: string }> {
  for (let i = 0; i < 200; i++) {
    const { body } = await agent().get(`/api/scans/${id}`);
    if (!['queued', 'running'].includes(body.state)) return body;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error('scan did not finish');
}
const zipOf = (entries: Record<string, string>) => new Promise<Buffer>((resolve) => {
  const zip = new yazl.ZipFile();
  for (const [n, d] of Object.entries(entries)) zip.addBuffer(Buffer.from(d), n);
  zip.end();
  const parts: Buffer[] = [];
  zip.outputStream.on('data', (d: Buffer) => parts.push(d)).on('end', () => resolve(Buffer.concat(parts)));
});

let before: string[];
beforeEach(async () => { before = await leftovers(); });
afterEach(async () => {
  config.anthropicApiKey = '';
  config.firebaseProjectId = '';
  config.allowUnauthenticated = true;
  askAi.mockReset();
  expect(await leftovers()).toEqual(before);
});

describe('scans', () => {
  it('audits a snippet with static checks only, and says so', async () => {
    const res = await agent().post('/api/scans/snippet').send({ code: VULN, filename: 'server.ts' }).expect(202);
    const { state, result } = await finish(res.body.scanId);
    expect(state).toBe('done');
    expect(result.findings.map((f) => f.cwe)).toEqual(expect.arrayContaining(['CWE-89', 'CWE-1188']));
    expect(result.endpoints[0]).toMatchObject({ method: 'GET', path: '/users/:id' });
    expect(result.uatCases.length).toBeGreaterThan(0);
    expect(result.engines.find((e) => e.id === 'ai')).toMatchObject({ state: 'skipped' });
    expect(result).toMatchObject({ aiProvider: null, aiModel: null });
    expect(askAi).not.toHaveBeenCalled();
    expect(result.healthScore).toBeLessThanOrEqual(60);
  });

  it('honors Static Only even when a provider is configured', async () => {
    config.anthropicApiKey = 'test';
    const res = await agent().post('/api/scans/snippet').send({ code: VULN, filename: 'server.ts', useAi: false }).expect(202);
    const { result } = await finish(res.body.scanId);
    expect(askAi).not.toHaveBeenCalled();
    expect(result.aiProvider).toBeNull();
    expect(result.uatCases.length).toBeGreaterThan(0);
    const uat = await agent().post('/api/uat/generate').send({ projectName: 'p', endpoints: result.endpoints, forms: [] }).expect(200);
    expect(uat.body.generatedBy).toBeNull();
    await agent().post('/api/loadtest/script').send({ config: { targetUrl: 'http://localhost:9', vus: 1, durationSec: 10, rampUpSec: 2 }, endpoints: result.endpoints }).expect(200);
    expect(askAi).not.toHaveBeenCalled();
  });

  it('reports the provider without exposing its key', async () => {
    config.anthropicApiKey = 'test-secret';
    const { body, text } = await agent().get('/api/health').expect(200);
    expect(body.ai).toMatchObject({ provider: 'anthropic', ready: true, label: 'Anthropic Claude' });
    expect(text).not.toContain('test-secret');
  });

  it('audits a ZIP and strips the wrapper folder', async () => {
    const res = await agent().post('/api/scans/zip').attach('file', await zipOf({ 'app/src/s.ts': VULN, 'app/a.ts': 'ok' }), 'app.zip').expect(202);
    const { result } = await finish(res.body.scanId);
    expect(result.projectName).toBe('app');
    expect(result.findings.every((f) => f.file === 'src/s.ts')).toBe(true);
  });

  it('scans a folder upload and reports its coverage, modules and links', async () => {
    const skipped = JSON.stringify([{ reason: 'node_modules folder', files: 900, folders: 0 }]);
    const res = await agent().post('/api/scans/zip').field('sourceType', 'folder').field('skipped', skipped)
      .attach('file', await zipOf(Object.fromEntries(fullStack.map((f) => [f.path, f.content]))), 'shop.zip').expect(202);
    const { result } = await finish(res.body.scanId);
    expect(result.sourceType).toBe('folder');
    expect(result.project).toMatchObject({ structure: 'Monorepo', coverage: { scanned: fullStack.length, found: fullStack.length + 900, ai: null }, links: { apiCalls: 7, matched: 5 } });
    expect(result.project.coverage.statement).toMatch(/^(\d+)\/\1 source files statically scanned; no files sent/);
    expect(result.findings.find((f) => f.title.startsWith('Sign-in check missing'))).toMatchObject({ source: 'cross-file', module: 'Orders' });
    expect(new Set(result.findings.map((f) => `${f.file}:${f.line}:${f.cwe}`)).size).toBeGreaterThan(8);
    expect(result.findings.filter((f) => f.cwe === 'CWE-862')).toHaveLength(1);
    expect(result.endpoints.find((e) => e.path === '/api/orders')!.module).toBe('Orders');
    await agent().post('/api/scans/zip').field('skipped', '{bad').attach('file', await zipOf({ 'a.ts': 'x' }), 'a.zip').expect(400);
  });

  it('scans a local folder without changing it', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cs-local-'));
    try {
      await fs.mkdir(path.join(dir, 'src'));
      await fs.mkdir(path.join(dir, 'node_modules'));
      await fs.writeFile(path.join(dir, 'src/server.ts'), VULN, { mode: 0o444 });
      await fs.writeFile(path.join(dir, 'node_modules/x.js'), VULN);
      await fs.writeFile(path.join(dir, 'logo.png'), 'x');
      const res = await agent().post('/api/scans/local').send({ path: dir }).expect(202);
      const { state, result } = await finish(res.body.scanId);
      expect(state).toBe('done');
      expect(result).toMatchObject({ sourceType: 'local', projectName: path.basename(dir), fileStats: { scanned: 1, ignored: 1 } });
      expect(result.findings.some((f) => f.file === 'src/server.ts' && f.cwe === 'CWE-89')).toBe(true);
      expect(result.project.coverage.skipped).toEqual(expect.arrayContaining([{ reason: 'node_modules folder', files: 0, folders: 1 }]));
      expect(JSON.stringify(result)).not.toContain(JSON.stringify(dir).slice(1, -1));
      expect(await fs.readFile(path.join(dir, 'src/server.ts'), 'utf8')).toBe(VULN);
      expect((await fs.readdir(dir)).sort()).toEqual(['logo.png', 'node_modules', 'src']);
    } finally {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });

  it('refuses unsafe local paths, and local scans anywhere but on this computer', async () => {
    const bad = ['relative/path', '', '\\\\server\\share', '//server/share', '\\\\?\\C:\\Windows', path.parse(process.cwd()).root, path.join(process.cwd(), 'does-not-exist'), path.join(process.cwd(), 'package.json'), config.scanRoot, path.dirname(config.scanRoot)];
    for (const p of bad) expect([p, (await agent().post('/api/scans/local').send({ path: p })).status]).toEqual([p, 400]);
    const body = { path: process.cwd() };
    await agent().post('/api/scans/local').set('X-Forwarded-For', '192.168.1.9').send(body).expect(403);
    await agent().post('/api/scans/local').set('Origin', 'https://evil.example').send(body).expect(403);
    const host = config.host;
    config.host = '0.0.0.0';
    try {
      await agent().post('/api/scans/local').send(body).expect(403);
      expect((await agent().get('/api/health')).body.localPathScan).toBe(false);
    } finally {
      config.host = host;
    }
    config.firebaseProjectId = 'demo-project';
    await agent().post('/api/scans/local').send(body).expect(401);
    config.firebaseProjectId = '';
    config.allowUnauthenticated = false;
    expect((await agent().get('/api/health')).body.localPathScan).toBe(false);
    await agent().post('/api/scans/local').send(body).expect(503);
  });

  it('merges Claude findings, reviews static hits, and redacts what it sends', async () => {
    config.anthropicApiKey = 'test';
    const secret = ['AKIA', 'Q3EGRTZX7WPLM2NB'].join('');
    askAi.mockImplementation(async ({ prompt, system }: { prompt: string; system: string }) => {
      expect(prompt).not.toContain(secret);
      if (system.includes('security engineer')) {
        const sql = /(F_\d+): SQL built/.exec(prompt)![1];
        return { findings: [{ title: 'IDOR', severity: 'High', category: 'Security', cwe: 'CWE-639', file: 'server.ts', line: 3, confidence: 88, explanation: 'e', recommendation: 'r', before: "app.get('/users/:id', (req, res) => {", after: "app.get('/users/:id', requireAuth, (req, res) => {" }],
          static_reviews: [{ id: sql, false_positive: true, reason: 'test' }, { id: 'F_001', false_positive: true, reason: 'secrets stay' }] };
      }
      if (system.includes('QA lead')) return { cases: [{ module: 'Users', type: 'Role/Auth', scenario: 's', preconditions: 'p', steps: ['1. Go'], expected_result: 'x', priority: 'High' }] };
      return { summary: 'Summary.' };
    });
    const res = await agent().post('/api/scans/snippet').send({ code: `${VULN}const k = "${secret}";`, filename: 'server.ts' });
    const { result } = await finish(res.body.scanId);
    expect(result.summary).toBe('Summary.');
    expect(result.aiProvider).toBe('Anthropic Claude');
    expect(result.findings.find((f) => f.source === 'ai')).toMatchObject({ line: 3, fix: { startLine: 3 } });
    // Critical results and secrets stay in the score, marked for a person to decide.
    const sqlHit = result.findings.find((f) => f.cwe === 'CWE-89')!;
    expect(sqlHit).toMatchObject({ severity: 'Critical', aiDisputed: true, reviewNote: 'test' });
    expect(sqlHit.likelyFalsePositive).toBeUndefined();
    expect(result.severityCounts.Critical).toBeGreaterThanOrEqual(2);
    expect(result.healthScore).toBeLessThanOrEqual(60);
    expect(result.findings.find((f) => f.source === 'secrets')!.likelyFalsePositive).toBeUndefined();
    expect(result.uatCases[0]).toMatchObject({ id: 'UAT_001', steps: ['Go'] });
  });

  it('still finishes when Claude fails', async () => {
    config.anthropicApiKey = 'test';
    const { AiError } = await import('../src/services/aiProvider.js');
    askAi.mockRejectedValue(new AiError('The Anthropic rate limit was reached'));
    const res = await agent().post('/api/scans/snippet').send({ code: VULN, filename: 'server.ts' });
    const { state, result } = await finish(res.body.scanId);
    expect(state).toBe('done');
    expect(result.engines.find((e) => e.id === 'ai')).toMatchObject({ state: 'error' });
    expect(result.aiProvider).toBeNull();
    expect(result.uatCases.length).toBeGreaterThan(0);
  });

  it('allows one active scan per user, and cancelling removes its files', async () => {
    config.anthropicApiKey = 'test';
    askAi.mockImplementation(({ signal }: { signal: AbortSignal }) => new Promise((_r, reject) => signal.addEventListener('abort', () => reject(new Error('aborted')))));
    const res = await agent().post('/api/scans/snippet').send({ code: VULN, filename: 'server.ts' }).expect(202);
    await agent().post('/api/scans/snippet').send({ code: 'x' }).expect(409);
    await vi.waitFor(() => expect(askAi).toHaveBeenCalled());
    await agent().delete(`/api/scans/${res.body.scanId}`).expect(204);
    expect((await finish(res.body.scanId)).state).toBe('cancelled');
  });

  it('rejects bad input', async () => {
    await agent().post('/api/scans/zip').attach('file', Buffer.from('x'), 'a.txt').expect(400);
    await agent().post('/api/scans/zip').attach('file', Buffer.alloc(1_200_000), 'a.zip').expect(413);
    await agent().post('/api/scans/zip').expect(400);
    await agent().post('/api/scans/snippet').send({ code: 'x', filename: '../../evil.ts' }).expect(400);
    await agent().post('/api/scans/github').send({ repoUrl: 'https://evil.example/a/b' }).expect(400);
    await agent().post('/api/scans/snippet').set('Content-Type', 'application/json').send('{bad').expect(400);
    await agent().get('/api/scans/nope').expect(404);
    const res = await agent().post('/api/scans/zip').attach('file', Buffer.from('not a zip'), 'a.zip').expect(202);
    expect(await finish(res.body.scanId)).toMatchObject({ state: 'failed', error: expect.stringContaining('ZIP') });
  });
});

describe('access control', () => {
  it('fails closed when sign-in is not configured', async () => {
    config.allowUnauthenticated = false;
    await agent().get('/api/scans/x').expect(503);
  });
  it('rejects missing and forged tokens', async () => {
    config.firebaseProjectId = 'demo-project';
    await agent().get('/api/scans/x').expect(401);
    const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const forged = `${b64({ alg: 'none' })}.${b64({ sub: 'admin', aud: 'demo-project' })}.`;
    await agent().get('/api/scans/x').set('Authorization', `Bearer ${forged}`).expect(401);
  });
  it('blocks other origins and hosts in local mode', async () => {
    const local = request(createApp());
    await local.get('/api/scans/x').set('Origin', 'https://evil.example').expect(403);
    await local.get('/api/scans/x').set('Host', 'evil.example').expect(403);
    await local.get('/api/scans/x').set('Origin', 'http://localhost:5173').expect(404);
  });
});

describe('generators', () => {
  const endpoints = [{ method: 'GET', path: '/a/:id', file: 'a', line: 1, authHint: true }];
  const cfg = { targetUrl: 'http://localhost:9', vus: 1, durationSec: 10, rampUpSec: 2 };
  it('falls back to templates without Claude', async () => {
    const uat = await agent().post('/api/uat/generate').send({ projectName: 'p', endpoints, forms: [] }).expect(200);
    expect(uat.body.generatedBy).toBeNull();
    const k6 = await agent().post('/api/loadtest/script').send({ config: cfg, endpoints }).expect(200);
    expect(k6.body.script).toContain("from 'k6/http'");
  });
  it('validates load test settings and targets', async () => {
    await agent().post('/api/loadtest/script').send({ config: { ...cfg, targetUrl: 'file:///etc/passwd' }, endpoints }).expect(400);
    await agent().post('/api/loadtest/script').send({ config: { ...cfg, rampUpSec: 10 }, endpoints }).expect(400);
    await agent().post('/api/loadtest/run').send({ config: cfg, script: 'open("/etc/passwd")' }).expect(400);
  });
});
