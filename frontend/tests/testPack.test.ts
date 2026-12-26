import fs from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
import { describe, expect, it, vi } from 'vitest';
import { demoScans } from '../src/data/demoData';
import { EDITIONS, OWASP, owaspMatrix, owaspOf } from '../src/services/owasp';
import { scorecard, topRisks } from '../src/services/scorecard';
import { buildApiTests } from '../src/services/testPack/apiTests';
import { buildE2eTests } from '../src/services/testPack/e2eTests';
import { buildPostman } from '../src/services/testPack/postman';
import type { Endpoint, Finding, FullScan } from '../src/types';

vi.mock('../src/services/firebase', () => ({ db: {}, auth: {} }));
const scan = demoScans()[0]!;
const withDetails = (patch: Partial<FullScan['details']>): FullScan => ({ ...scan, details: { ...scan.details, ...patch } });
const route = (method: string, path: string, extra: Partial<Endpoint> = {}): Endpoint => ({ method, path, file: 'a.ts', line: 1, authHint: true, ...extra }) as Endpoint;
const syntaxErrors = (code: string) => (ts.transpileModule(code, { reportDiagnostics: true, compilerOptions: { target: ts.ScriptTarget.ES2022 } }).diagnostics ?? []).map((d) => d.messageText);

describe('OWASP matrix', () => {
  const make = (patch: Partial<Finding>): Finding => ({ ...scan.details.findings[0]!, id: 'X', severity: 'High', confidence: 90, category: 'Security', source: 'patterns', likelyFalsePositive: false, ...patch });
  it.each(EDITIONS)('lists each weakness once in %s', (edition) => {
    const all = OWASP[edition].flatMap((c) => c.cwes);
    expect(new Set(all).size).toBe(all.length);
  });
  it.each([['CWE-639', 'A01'], ['CWE-328', 'A02'], ['CWE-89', 'A03'], ['CWE-1284', 'A04'], ['CWE-942', 'A05'], ['CWE-798', 'A07'], ['CWE-1357', 'A08'], ['CWE-532', 'A09'], ['CWE-918', 'A10'], [null, null], ['CWE-1050', null]])('%s → %s', (cwe, id) => {
    expect(owaspOf({ cwe, category: 'Security', source: 'patterns' }, '2021')).toBe(id);
  });
  it.each([['CWE-639', 'A01'], ['CWE-918', 'A01'], ['CWE-942', 'A02'], ['CWE-1357', 'A03'], ['CWE-328', 'A04'], ['CWE-89', 'A05'], ['CWE-602', 'A06'], ['CWE-798', 'A07'], ['CWE-502', 'A08'], ['CWE-532', 'A09'], ['CWE-209', 'A10'], ['CWE-390', 'A10']])('2025: %s → %s', (cwe, id) => {
    expect(owaspOf({ cwe, category: 'Security', source: 'patterns' })).toBe(id);
  });
  it('places every weakness that the rules can report, except pure quality ones', () => {
    const dir = path.resolve(import.meta.dirname, '../../backend/src/services');
    const used = new Set(fs.readdirSync(dir).flatMap((f) => fs.readFileSync(path.join(dir, f), 'utf8').match(/CWE-\d+/g) ?? []));
    expect(used.size).toBeGreaterThan(40);
    for (const edition of EDITIONS) expect([...used].filter((cwe) => !owaspOf({ cwe, category: 'Security', source: 'patterns' }, edition)).sort()).toEqual(['CWE-1050']);
  });
  it('explains each status, and keeps licenses out', () => {
    for (const edition of EDITIONS) for (const r of owaspMatrix(scan.details, edition)) expect(r.why.length).toBeGreaterThan(20);
    expect(owaspMatrix(withDetails({ findings: [make({ cwe: 'CWE-89', title: 'Bad query', file: 'db.ts' })], findingStatus: {} }).details).find((r) => r.id === 'A05')!.why).toContain('"Bad query" in db.ts');
    expect(owaspOf({ cwe: null, category: 'Dependencies', source: 'supply-chain' })).toBeNull();
    expect(owaspOf({ cwe: 'CWE-693', category: 'Security', source: 'dast', title: 'Header missing: X' })).toBe('A02');
  });
  it('puts npm audit results under components', () => { expect(owaspOf({ cwe: 'CWE-79', category: 'Dependencies', source: 'npm-audit' }, '2021')).toBe('A06'); expect(owaspOf({ cwe: 'CWE-79', category: 'Dependencies', source: 'npm-audit' })).toBe('A03'); });
  it('follows severity, triage and which engines ran', () => {
    const status = (findings: Finding[], findingStatus = {}, engines: FullScan['details']['engines'] = []) => Object.fromEntries(owaspMatrix(withDetails({ findings, findingStatus, engines }).details, '2021').map((r) => [r.id, r.status]));
    expect(status([make({ cwe: 'CWE-89' })])).toMatchObject({ A03: 'Fail', A01: 'Pass', A06: 'Not checked' });
    expect(status([make({ cwe: 'CWE-89', severity: 'Medium' })]).A03).toBe('Warning');
    expect(status([make({ cwe: 'CWE-89' })], { X: 'Fixed' }).A03).toBe('Pass');
    expect(status([], {}, [{ id: 'npm-audit', label: '', state: 'ok', message: '' }]).A06).toBe('Pass');
  });
});

describe('scorecard', () => {
  it('stays within 0 to 100 and rises when problems are fixed', () => {
    const before = scorecard(scan);
    expect(before.map((s) => s.label)).toEqual(['Security', 'AI-Bug Resilience', 'OWASP Readiness', 'Accessibility', 'Performance & Hygiene', 'Test Coverage Readiness']);
    for (const s of before) { expect(s.score).toBeGreaterThanOrEqual(0); expect(s.score).toBeLessThanOrEqual(100); }
    const after = scorecard(withDetails({ findingStatus: Object.fromEntries(scan.details.findings.map((f) => [f.id, 'Fixed' as const])) }));
    expect(after[0]!.score).toBe(100);
    expect(after[2]!.score).toBe(100);
  });
  it('says what was not checked instead of guessing', () => {
    const { accessibility: _a, hygiene: _h, ...old } = scan.details;
    expect(scorecard({ ...scan, details: old }).map((s) => s.score === null)).toEqual([false, false, false, true, true, true]);
  });
  it('picks five distinct risks, worst first', () => {
    const risks = topRisks(scan);
    expect(risks).toHaveLength(5);
    expect(risks[0]!.finding.severity).toBe('Critical');
    expect(new Set(risks.map((r) => r.finding.title)).size).toBe(5);
  });
});

const hostile = "/api/x'`${process.exit(1)}\\\u2028/:id";
const routes = [route('GET', '/api/orders'), route('GET', '/api/orders/:id'), route('POST', '/api/orders', { bodyFields: ['productId', 'quantity', 'email'] }), route('DELETE', '/api/admin/users/:id'), route('POST', '/api/auth/login', { authHint: false, bodyFields: ['email', 'password'] }), route('GET', '/api/health', { authHint: false }), route('PUT', hostile, { bodyFields: ["a'b`${1}"] })];
const pages = [route('PAGE', '/', { authHint: false }), route('PAGE', '/login', { authHint: false, components: ['Login'] }), route('PAGE', '/orders/:id', { components: ['Guard', 'Order'] })];
const forms = [{ file: 'src/Login.tsx', fields: ['email', 'password'] }, { file: 'src/Order.tsx', fields: ['quantity', 'note'] }, { file: "src/Od'd`${1}.tsx", fields: ["x'\"]`"] }] as FullScan['details']['forms'];
const full = withDetails({ endpoints: [...routes, ...pages], forms });

describe('API tests', () => {
  const code = buildApiTests(full);
  it('is valid TypeScript, also for hostile route names', () => {
    expect(syntaxErrors(code)).toEqual([]);
    expect(code).not.toContain('\u2028');
  });
  it('covers every route with all five cases', () => {
    const suites = code.split(/^describe\(/m).slice(1);
    expect(suites).toHaveLength(routes.length);
    for (const s of suites) for (const status of ['20\\d', '400', '401', '403', '404']) expect(s).toMatch(new RegExp(`"${status}: `));
  });
  it('sends no changing request unless writes are allowed', () => {
    for (const block of code.split(/\n  (?=when\(|it\()/).filter((b) => /call\("(?:POST|PUT|PATCH|DELETE)"/.test(b) && !/login|does-not-exist/.test(b))) expect(block).toMatch(/^when\(WRITES/);
  });
  it('says so when there are no routes', () => { expect(buildApiTests(withDetails({ endpoints: [] }))).toContain('it.todo('); });
});

describe('browser tests', () => {
  const code = buildE2eTests(full);
  it('is valid TypeScript, also for hostile names', () => { expect(syntaxErrors(code)).toEqual([]); });
  it('covers pages, sign-in, forms and a phone screen', () => {
    for (const text of ['path: "/orders/:id", signIn: true', "test.describe('Sign in'", 'width: 375', 'Form in src/Order.tsx', 'page.goto(at("/orders/:id"))']) expect(code).toContain(text);
    // The page of the third form is unknown, so its tests wait for the developer.
    expect(code.match(/test\.fixme\(/g)).toHaveLength(2);
  });
  it('works without pages or forms', () => {
    const empty = buildE2eTests(withDetails({ endpoints: [], forms: [] }));
    expect(syntaxErrors(empty)).toEqual([]);
    expect(empty).toContain('path: "/"');
  });
});

describe('Postman collection', () => {
  const c = buildPostman(full);
  const items = c.item.flatMap((f) => f.item);
  it('is v2.1 with one request per route and no pages', () => {
    expect(c.info.schema).toContain('/v2.1.0/');
    expect(items).toHaveLength(routes.length);
    expect(items[0]!.name).toBe('POST /api/auth/login');
  });
  it('fills bodies, path variables and tokens', () => {
    const by = (name: string) => items.find((i) => i.name === name)!.request as { auth?: unknown; body?: { raw: string }; url: { variable?: unknown } };
    expect(JSON.parse(by('POST /api/orders').body!.raw)).toEqual({ productId: 1, quantity: 1, email: 'tester@example.com' });
    expect(by('GET /api/orders/:id').url.variable).toMatchObject([{ key: 'id' }]);
    expect(by('GET /api/health').auth).toEqual({ type: 'noauth' });
    expect(by('GET /api/orders').auth).toBeUndefined();
    expect(JSON.stringify(by('DELETE /api/admin/users/:id').auth)).toContain('{{adminToken}}');
    expect(c.auth.bearer[0]!.value).toBe('{{authToken}}');
  });
});

describe('grouping by module', () => {
  const inModule = (module: string, e: Endpoint) => ({ ...e, module });
  const grouped = withDetails({
    endpoints: [inModule('Orders', route('GET', '/api/orders')), inModule('Users */ x', route('GET', '/api/users')), inModule('Orders', route('POST', '/api/basket')), inModule('Orders', route('PAGE', '/orders'))],
    forms: Array.from({ length: 45 }, (_, i) => ({ file: `src/Form${i}.tsx`, fields: ['note'], module: i % 2 ? 'Orders' : 'Users' })),
  });
  it('gives Postman one folder per module', () => {
    expect(buildPostman(grouped).item.map((f) => [f.name, f.item.length])).toEqual([['Orders', 2], ['Users */ x', 1]]);
  });
  it('keeps the API tests of a module together', () => {
    const code = buildApiTests(grouped);
    expect(syntaxErrors(code)).toEqual([]);
    expect([...code.matchAll(/^describe\("(\w+)/gm)].map((m) => m[1])).toEqual(['Orders', 'Orders', 'Users']);
  });
  it('writes browser tests for every form, however many there are', () => {
    const code = buildE2eTests(grouped);
    expect(syntaxErrors(code)).toEqual([]);
    expect(code.match(/: Form in /g)).toHaveLength(45);
    expect(code).toContain('module: "Orders"');
  });
});
