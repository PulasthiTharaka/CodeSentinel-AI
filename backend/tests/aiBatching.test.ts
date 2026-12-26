import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { config } from '../src/config.js';
import { auditWithAi, mergeAcrossChunks } from '../src/services/aiAuditor.js';
import { AiError } from '../src/services/aiProvider.js';
import { rankFiles } from '../src/services/riskRanking.js';
import type { RawFinding } from '../src/services/secretScanner.js';
import { chunkFiles } from '../src/utils/tokenChunker.js';

const askAi = vi.hoisted(() => vi.fn());
vi.mock('../src/services/aiProvider.js', async (original) => ({ ...(await original<typeof import('../src/services/aiProvider.js')>()), askAi }));

const file = (path: string, content = 'const a = 1;') => ({ path, content });
const lines = (n: number) => Array.from({ length: n }, (_, i) => `const value${i} = ${i};`).join('\n');
const context = { connected: new Set<string>(), moduleOf: (p: string) => p.split('/')[0]!, describe: (_paths: ReadonlySet<string>) => '' };
const audit = (files: { path: string; content: string }[], ctx = context) => auditWithAi(files, [], ctx, new AbortController().signal, () => undefined);
const none = { findings: [], static_reviews: [] };

beforeEach(() => { config.anthropicApiKey = 'test'; });
afterEach(() => { config.anthropicApiKey = ''; config.aiChunkTokens = 0; config.aiTokenBudget = 0; askAi.mockReset(); });

it('reads high-risk files first and keeps each feature together', () => {
  const order = rankFiles([
    file('ui/Button.tsx'), file('orders/orders.controller.ts', 'req.body; prisma.order'), file('ui/theme.ts'), file('auth/login.ts', 'req.body; jsonwebtoken'), file('firestore.rules', 'allow read;'),
    file('orders/orders.routes.ts'), file('auth/session.ts'),
  ], [], new Set(), context.moduleOf);
  expect(order.filter((r) => r.high).map((r) => r.file.path).sort()).toEqual(['auth/login.ts', 'auth/session.ts', 'firestore.rules', 'orders/orders.controller.ts', 'orders/orders.routes.ts']);
  expect(order.slice(-2).map((r) => r.file.path).sort()).toEqual(['ui/Button.tsx', 'ui/theme.ts']);
  const features = order.filter((r) => r.high).map((r) => context.moduleOf(r.file.path));
  expect(features.filter((m, i) => m !== features[i - 1])).toHaveLength(3);
});

it('repeats a few lines where a long file is split, and loses none', () => {
  const { chunks } = chunkFiles([file('a.ts', lines(600))], 1500, 100_000, 10);
  const parts = chunks.flatMap((c) => c.parts);
  expect(parts.length).toBeGreaterThan(2);
  expect(chunks.every((c) => c.tokens <= 1600)).toBe(true);
  const numbers = parts.map((p) => p.text.split('\n').map((l) => Number(l.split('|')[0])));
  for (let i = 1; i < numbers.length; i++) expect(numbers[i]![0]).toBe(numbers[i - 1]!.at(-1)! - 9);
  expect(new Set(numbers.flat()).size).toBe(600);
});

it('reports exactly what was read when the budget is too small', async () => {
  Object.assign(config, { aiChunkTokens: 2000, aiTokenBudget: 4000 });
  askAi.mockResolvedValue(none);
  const res = await audit([file('auth/a.ts', lines(300)), file('auth/b.ts', lines(300)), file('ui/x.ts', lines(20)), file('ui/y.ts', lines(20))]);
  expect(res.coverage).toMatchObject({ eligible: 4, highRisk: 2, highRiskAudited: 1, audited: 3, failedRequests: 0, missedHighRisk: ['auth/b.ts'] });
  expect(res.status).toMatchObject({ state: 'partial', message: expect.stringContaining('1 of 2 high-risk files') });
});

it('counts a long file only when every part was answered, and stops after repeated failures', async () => {
  Object.assign(config, { aiChunkTokens: 1000 });
  askAi.mockResolvedValueOnce(none).mockRejectedValue(new AiError('The rate limit was reached'));
  const files = [file('auth/a.ts', lines(900)), ...Array.from({ length: 12 }, (_, i) => file(`ui/${i}.ts`, lines(100)))];
  const res = await audit(files);
  expect(res.coverage).toMatchObject({ audited: 0, highRiskAudited: 0, missedHighRisk: ['auth/a.ts'] });
  expect(askAi.mock.calls.length).toBeLessThan(8);
  expect(res.status.message).toContain('were not sent');
});

it('shows each request the connections of its own files, without secrets', async () => {
  askAi.mockResolvedValue(none);
  const secret = ['AKIA', 'Q3EGRTZX7WPLM2NB'].join('');
  await audit([file('auth/a.ts')], { ...context, describe: (paths: ReadonlySet<string>) => `${[...paths].join()} sends POST /x ${secret}` });
  const { prompt } = askAi.mock.calls[0]![0] as { prompt: string };
  expect(prompt).toContain('auth/a.ts sends POST /x');
  expect(prompt).not.toContain(secret);
});

it('merges one problem that two requests reported', () => {
  const f = (over: Partial<RawFinding>): RawFinding => ({ title: 'Missing owner check', severity: 'High', category: 'Security', cwe: 'CWE-639', file: 'a.ts', line: 10, confidence: 80, explanation: '', recommendation: '', source: 'ai', fix: null, ...over });
  const fix = { before: 'a', after: 'b', startLine: 10 };
  const merged = mergeAcrossChunks([f({}), f({ line: 12, title: 'IDOR on order', confidence: 70, fix }), f({ line: 90 }), f({ file: 'b.ts' }), f({ cwe: null, line: 14, title: 'missing owner check.', confidence: 60 })]);
  expect(merged.map((m) => [m.file, m.line])).toEqual([['a.ts', 10], ['a.ts', 90], ['b.ts', 10]]);
  expect(merged[0]!.fix).toEqual(fix);
});
