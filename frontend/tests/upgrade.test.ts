import 'fake-indexeddb/auto';
import { Validator } from '@seriousme/openapi-schema-validator';
import type { Log } from 'sarif';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { parse } from 'yaml';
import { demoScans } from '../src/data/demoData';
import { buildArchitecture } from '../src/services/architecture';
import type { LiveResult } from '../src/services/api';
import { localDb, deleteFull, loadFull, saveFull } from '../src/services/codeCache';
import { buildWorkbook } from '../src/services/excelExport';
import { createDemoStore, demoFlag } from '../src/services/demoMode';
import { prepareDetails } from '../src/services/firestoreStore';
import { mergeLive } from '../src/services/live';
import { buildOpenApi, openApiPath } from '../src/services/openapi';
import { buildPdf } from '../src/services/pdfExport';
import { buildSarif } from '../src/services/sarif';
import { compareScans, signed } from '../src/services/scanDiff';
import { createLocalStore } from '../src/services/scanStore';
import { awaitsDecision, lockFindings, statusOf, tally } from '../src/services/scoring';
import { buildWorkflow } from '../src/services/testPack/ciWorkflow';
import { buildPackFile, missingReason, PACK } from '../src/services/testPack';
import type { Endpoint, Finding, FullScan, IssueStatus } from '../src/types';

vi.mock('../src/services/firebase', () => ({ db: {}, auth: {} }));
const scan = demoScans()[0]!;
/** The same data, as if a person had scanned it. */
const real = (scanId: string): FullScan => ({ summary: { ...scan.summary, scanId, isDemo: false }, details: { ...scan.details, scanId } });
const make = (over: Partial<Finding>): Finding => ({ id: 'F_1', title: 'Bug', severity: 'High', category: 'Security', cwe: 'CWE-79', file: 'a.ts', line: 10, confidence: 90, explanation: 'Why', recommendation: 'Do', source: 'patterns', fix: null, ...over });
const withFindings = (findings: Finding[], findingStatus: Record<string, IssueStatus> = {}, over: Partial<FullScan['details']> = {}): FullScan => ({ summary: { ...scan.summary, ...tally(findings, findingStatus) }, details: { ...scan.details, findings, findingStatus, ...over } });
const route = (method: string, path: string, extra: Partial<Endpoint> = {}): Endpoint => ({ method, path, file: 'a.ts', line: 1, authHint: true, ...extra });

describe('AI disputes', () => {
  it('count until a person decides, also in scans saved before the lock', () => {
    const findings = lockFindings([make({ id: 'a', severity: 'Critical', likelyFalsePositive: true, reviewNote: 'Fine' }), make({ id: 'b', source: 'secrets', likelyFalsePositive: true }), make({ id: 'c', likelyFalsePositive: true })]);
    expect(findings.map((f) => statusOf(f, {}))).toEqual(['Open', 'Open', 'Ignored']);
    expect(tally(findings, {}).severityCounts).toMatchObject({ Critical: 1, High: 1 });
    expect(awaitsDecision(findings[0]!, {})).toBe(true);
    expect(awaitsDecision(findings[0]!, { a: 'Open' })).toBe(false);
    expect(tally(findings, { a: 'Ignored' }).severityCounts.Critical).toBe(0);
  });
  it('are named in Excel and PDF', () => {
    const s = withFindings([make({ severity: 'Critical', aiDisputed: true, reviewNote: 'Test value' })]);
    expect(buildWorkbook(s).getWorksheet('Detailed Issues')!.getCell(2, 17).value).toBe('AI-Reviewed: Dispute. Test value');
    expect(buildPdf(s).output()).toContain('AI-Reviewed: Dispute');
  });
});

describe('storage', () => {
  afterEach(async () => { vi.unstubAllGlobals(); await localDb.clear(); });
  const memory = (limit = Infinity) => {
    const data = new Map<string, string>();
    return { getItem: (k: string) => data.get(k) ?? null, setItem: (k: string, v: string) => { if (v.length > limit) throw new DOMException('Full', 'QuotaExceededError'); data.set(k, v); }, removeItem: (k: string) => { data.delete(k); } };
  };
  const huge = () => { const s = structuredClone(scan); s.summary.isDemo = false; s.summary.scanId = s.details.scanId = 'huge'; s.details.findings = Array.from({ length: 3000 }, (_, i) => make({ id: `F_${i}`, explanation: 'x'.repeat(2500) })); return s; };
  it('keeps a scan far above 5 MB in IndexedDB', async () => {
    vi.stubGlobal('localStorage', memory(5_000_000));
    const big = huge();
    expect(JSON.stringify(big).length).toBeGreaterThan(7_000_000);
    await createLocalStore().save(big);
    // A new store reads from the database, like a reload.
    expect((await createLocalStore().details('huge'))!.findings).toHaveLength(3000);
  });
  it('falls back to localStorage without a database, and says when that is full', async () => {
    vi.stubGlobal('localStorage', memory(5_000_000));
    vi.stubGlobal('indexedDB', { open: () => { throw new Error('blocked'); } });
    await createLocalStore().save(real('mine'));
    expect(await createLocalStore().details('mine')).toBeTruthy();
    await expect(createLocalStore().save(huge())).rejects.toThrow('full or blocked');
  });
  it('keeps the complete scan of a signed-in user here, and only a slim one in the cloud', async () => {
    await saveFull('u', 'huge', huge().details);
    expect((await loadFull('u', 'huge'))!.findings).toHaveLength(3000);
    expect(await loadFull('other', 'huge')).toBeUndefined();
    await deleteFull('u', 'huge');
    expect(await loadFull('u', 'huge')).toBeUndefined();
    const { doc } = prepareDetails({ ...scan.details, patch: 'SOURCE CODE', shortened: true });
    expect(JSON.stringify(doc)).not.toContain('SOURCE CODE');
    expect(Object.keys(doc)).not.toContain('shortened');
    expect(doc.findings.every((f) => f.fix === null)).toBe(true);
  });
});

describe('sample data', () => {
  afterEach(async () => { vi.unstubAllGlobals(); await localDb.clear(); });
  it('is not there by default', async () => {
    expect(await createLocalStore().list()).toEqual([]);
    expect(demoFlag.get()).toBe(false);
  });
  it('is removed when an earlier version saved it among real scans', async () => {
    const old = [real('older'), ...demoScans()];
    vi.stubGlobal('localStorage', { getItem: (k: string) => (k === 'cs-demo-scans-v1' ? JSON.stringify(old) : null), removeItem: () => undefined });
    for (const s of [real('mine'), ...demoScans()]) await localDb.put(s);
    expect((await createLocalStore().list()).map((s) => s.scanId).sort()).toEqual(['mine', 'older']);
    expect((await localDb.all()).map((s) => s.summary.scanId).sort()).toEqual(['mine', 'older']);
  });
  it('stays apart from real scans, in memory only', async () => {
    await createLocalStore().save(real('mine'));
    const demo = createDemoStore(demoScans());
    expect((await demo.list()).every((s) => s.isDemo)).toBe(true);
    await expect(demo.save(real('other'))).rejects.toThrow('real scan');
    const id = 'demo-vibe-shop';
    const f = (await demo.details(id))!.findings[0]!;
    await demo.setFindingStatus(id, f.id, 'Fixed', scan.summary);
    expect((await demo.details(id))!.findingStatus[f.id]).toBe('Fixed');
    await demo.remove(id);
    expect(await demo.list()).toHaveLength(demoScans().length - 1);
    expect((await createLocalStore().list()).map((s) => s.scanId)).toEqual(['mine']);
    expect(await localDb.all()).toHaveLength(1);
  });
});

describe('scan comparison', () => {
  const base = withFindings([make({ id: '1', title: 'Kept', line: 10 }), make({ id: '2', title: 'Gone' }), make({ id: '3', title: 'Marked' }), make({ id: '4', title: 'Muted' })], { 3: 'Fixed' });
  it('finds new, fixed, unchanged and returned issues', () => {
    const head = withFindings([make({ id: '9', title: 'Kept', line: 55 }), make({ id: '8', title: 'New', severity: 'Critical' }), make({ id: '7', title: 'Marked' }), make({ id: '6', title: 'Muted' })], { 6: 'Ignored' });
    const d = compareScans(base, head);
    expect(d.added.map((x) => [x.finding.title, x.cameBack ?? false])).toEqual([['New', false], ['Marked', true]]);
    expect(d.fixed.map((x) => x.finding.title)).toEqual(['Gone']);
    expect(d.unchanged.map((x) => x.finding.title)).toEqual(['Kept']);
    expect(d.score.delta).toBe(head.summary.healthScore - base.summary.healthScore);
    expect([signed(22), signed(-3), signed(0)]).toEqual(['+22', '-3', '0']);
  });
  it('counts repeats, and finds nothing new in the same scan', () => {
    const one = withFindings([make({ id: '1' })]);
    const two = withFindings([make({ id: '1' }), make({ id: '2', line: 30 })]);
    expect(compareScans(one, two)).toMatchObject({ added: [{ finding: { line: 30 } }], unchanged: [{}], fixed: [] });
    expect(compareScans(scan, scan)).toMatchObject({ added: [], fixed: [], score: { delta: 0 } });
  });
  it('matches AI results by place, and skips checks that ran once', () => {
    const a = withFindings([make({ id: '1', source: 'ai', title: 'Script injection' }), make({ id: '2', source: 'dast', cwe: 'CWE-693', file: 'http://x/' })]);
    const b = withFindings([make({ id: '1', source: 'ai', title: 'Cross-site scripting', line: 14 })]);
    a.details.engines = [...a.details.engines, { id: 'live', label: '', state: 'ok', message: '' }];
    const d = compareScans(a, b);
    expect(d).toMatchObject({ added: [], fixed: [], notCompared: 1 });
    expect(d.unchanged).toHaveLength(1);
    expect(d.notes[0]).toContain('live app check');
  });
  it('does not call an issue fixed because the AI described it in the newer scan', () => {
    const engines = (state: 'ok' | 'skipped') => [{ id: 'ai', label: '', state, message: '' }];
    const plain = withFindings([make({ id: '1', cwe: 'CWE-602', source: 'cross-file', title: 'Server trusts "total"', line: 12 })], {}, { engines: engines('skipped') });
    const withAi = withFindings([make({ id: '1', cwe: 'CWE-602', source: 'ai', title: 'Client-trusted order total', line: 12 }), make({ id: '2', cwe: 'CWE-639', source: 'ai', title: 'Only the AI saw this' })], {}, { engines: engines('ok') });
    for (const d of [compareScans(plain, withAi), compareScans(withAi, plain)]) expect(d).toMatchObject({ added: [], fixed: [], unchanged: [{}], notCompared: 1 });
  });
});

it('writes SARIF 2.1.0 with stable fingerprints', () => {
  const s = withFindings([make({ id: '1', file: 'src/a b.ts' }), make({ id: '2', title: 'Header missing: X-Frame-Options', source: 'dast', file: 'http://localhost:3000/', line: 1 }), make({ id: '3', title: 'Muted' }), make({ id: '4', title: 'Done' })], { 3: 'Ignored', 4: 'Fixed' });
  // The type checks every property name against the published schema.
  const log: Log = buildSarif(s);
  const run = log.runs[0]!;
  expect(log.version).toBe('2.1.0');
  expect(run.results).toHaveLength(3);
  for (const r of run.results!) {
    expect(run.tool.driver.rules![r.ruleIndex!]!.id).toBe(r.ruleId);
    expect(r.locations![0]!.physicalLocation!.region!.startLine).toBeGreaterThan(0);
  }
  const bug = run.results!.find((r) => r.message.text!.startsWith('Bug'))!;
  expect(bug.locations![0]!.physicalLocation!.artifactLocation).toEqual({ uri: 'src/a%20b.ts', uriBaseId: '%SRCROOT%' });
  expect(run.results!.find((r) => r.message.text!.startsWith('Muted'))!.suppressions).toHaveLength(1);
  const moved = buildSarif(withFindings([make({ id: '1', file: 'src/a b.ts', line: 99 })]));
  expect(moved.runs[0]!.results[0]!.partialFingerprints).toEqual(bug.partialFingerprints);
});

it('writes a valid OpenAPI 3.1 file, whatever the code contains', async () => {
  const s = { ...scan, summary: { ...scan.summary, projectName: 'a: "b"\n# {{x}}\u2028' }, details: { ...scan.details, endpoints: [
    route('GET', '/api/orders/:id', { responseFields: ['id', 'total'], data: ['orders'] }), route('PUT', '/api/orders/:orderId', { bodyFields: ['quantity', 'email', 'a: "b"\n- c'] }), route('POST', '/api/login', { authHint: false, bodyFields: ['email', 'password'] }),
    route('GET', '/files/*path'), route('DELETE', '/api/a/:id(\\d+)/b/:id?'), route('GET', '/'), route('PAGE', '/home')] } };
  const text = buildOpenApi(s);
  const doc = parse(text) as { info: { title: string }; paths: Record<string, Record<string, { security: unknown[]; requestBody?: { content: Record<string, { schema: { properties: Record<string, { type?: string; format?: string }> } }> } }>> };
  const result = await new Validator().validate(text);
  expect(result.errors ?? []).toEqual([]);
  expect(result.valid).toBe(true);
  expect(doc.info.title).toBe('a: "b"\n# {{x}}\u2028 API');
  expect(Object.keys(doc.paths)).toEqual(['/api/orders/{id}', '/api/login', '/files/{path}', '/', '/api/a/{id}/b/{id2}']);
  expect(Object.keys(doc.paths['/api/orders/{id}']!)).toEqual(['get', 'put']);
  expect(doc.paths['/api/orders/{id}']!.put!.requestBody!.content['application/json']!.schema.properties).toMatchObject({ quantity: { type: 'integer' }, email: { format: 'email' } });
  expect(doc.paths['/api/login']!.post!.security).toEqual([]);
  expect(doc.paths['/api/orders/{id}']!.get!.security).toEqual([{ bearerAuth: [] }]);
  expect(openApiPath('/a/{id}').path).toBe('/a/{id}');
  expect((await new Validator().validate(buildOpenApi(scan))).valid).toBe(true);
});

it('draws the architecture, and groups large projects', () => {
  const small = buildArchitecture({ ...scan, details: { ...scan.details, endpoints: [...scan.details.endpoints, route('DELETE', '/api/carts/:id', { authHint: false, data: ['carts'] })] } })!;
  expect(small.source).toMatch(/^flowchart LR\n/);
  for (const part of ['subgraph FRONTEND', 'subgraph API', 'AUTH{{', 'subgraph DATA', 'RULES{{', 'broken call', 'no sign-in check seen']) expect(small.source).toContain(part);
  const evil = buildArchitecture({ ...scan, details: { ...scan.details, project: undefined, endpoints: [route('GET', '/a"] --> X; click X "javascript:alert(1)"<img>')] } })!;
  expect(evil.source).not.toMatch(/<img>|"\] --> X/);
  const many = buildArchitecture({ ...scan, details: { ...scan.details, endpoints: Array.from({ length: 200 }, (_, i) => route('GET', `/api/m${i % 8}/r${i}`, { module: `M${i % 8}` })) } })!;
  expect(many.grouped).toBe(true);
  expect(many.source.match(/\n    R\d+\[/g)).toHaveLength(8);
  expect(buildArchitecture({ ...scan, details: { ...scan.details, endpoints: [], project: undefined } })).toBeNull();
});

it('adds a live check to a scan, and replaces the one before', () => {
  const live = (...findings: Finding[]): LiveResult => ({ report: { target: 'http://localhost:3000/', checkedAt: '2027-01-01T00:00:00Z', requests: 9, checks: [{ name: 'CORS', status: 'fail', detail: 'Open' }] }, status: { id: 'live', label: 'Live app check', state: 'ok', message: '' }, findings });
  const dast = (id: string, title: string) => make({ id, title, source: 'dast', file: 'http://localhost:3000/', module: 'Live app' });
  const first = mergeLive(withFindings([make({})]), live(dast('L_001', 'A'), dast('L_002', 'B')));
  expect(first.summary.severityCounts.High).toBe(3);
  first.details.findingStatus = { L_002: 'Ignored' };
  const second = mergeLive(first, live(dast('L_001', 'B')));
  expect(second.details.findings.map((f) => f.title)).toEqual(['Bug', 'B']);
  expect(second.details.findingStatus).toEqual({ L_001: 'Ignored' });
  expect(second.details.engines.filter((e) => e.id === 'live')).toHaveLength(1);
  expect(JSON.stringify(buildWorkbook(second).getWorksheet('Live App Check')!.getSheetValues())).toContain('CORS');
  expect(buildPdf(second).output()).toContain('(Live app check)');
});

it('offers every file of the pack', async () => {
  for (const p of PACK) if (p.name !== 'load-test.k6.js') expect((await buildPackFile(scan, p.name)) as string).toBeTruthy();
  expect(missingReason(scan, 'codesentinel-fixes.patch')).toBeNull();
  expect(missingReason({ ...scan, details: { ...scan.details, patch: undefined } }, 'codesentinel-fixes.patch')).toContain('Not in this scan');
  const evil = buildWorkflow({ ...scan, summary: { ...scan.summary, projectName: 'x\n      run: rm -rf / ${{ secrets.A }}' } });
  const yml = parse(evil) as { jobs: { scan: { env: { SCAN_NAME: string }; steps: { run?: string; name?: string }[] } }; permissions: object };
  expect(yml.jobs.scan.env.SCAN_NAME).toBe('x-run-rm--rf-secrets.A');
  expect(yml.jobs.scan.steps.find((s) => s.name?.includes('compare'))!.run).toContain('--fail-on high');
  expect(yml.permissions).toEqual({ contents: 'read', 'security-events': 'write' });
});
