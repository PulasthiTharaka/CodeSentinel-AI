import ExcelJS from 'exceljs';
import { expect, it, vi } from 'vitest';
import { demoScans } from '../src/data/demoData';
import { buildWorkbook } from '../src/services/excelExport';
import { sideBySide } from '../src/services/lineDiff';
import { buildPdf, latin } from '../src/services/pdfExport';
import { areaRows, folderFor, inArea } from '../src/services/projectStats';
import { statusOf, tally } from '../src/services/scoring';

vi.mock('../src/services/firebase', () => ({ db: {}, auth: {} }));

const scan = demoScans()[0]!;

it('writes a workbook that opens with every sheet and the fix code', async () => {
  const wb = new ExcelJS.Workbook();
  await wb.xlsx.load(await buildWorkbook(scan).xlsx.writeBuffer());
  expect(wb.worksheets.map((w) => w.name)).toEqual(['Executive Summary', 'Detailed Issues', 'UAT Test Cases', 'Load Test Plan', 'Issue Status', 'OWASP Matrix', 'Accessibility', 'API Endpoints', 'Hygiene Metrics', 'Module Breakdown', 'Project Coverage', 'Supply Chain', 'Live App Check']);
  const issues = wb.getWorksheet('Detailed Issues')!;
  expect(issues.rowCount).toBe(scan.details.findings.length + 1);
  expect(String(issues.getCell(2, 13).value)).toContain('calculateTotalCents');
  expect(wb.getWorksheet('UAT Test Cases')!.rowCount).toBe(scan.details.uatCases.length + 1);
});

it('keeps formula-like text as text', async () => {
  const evil = structuredClone(scan);
  evil.details.findings[0]!.title = '=HYPERLINK("http://evil","x")';
  const wb = new ExcelJS.Workbook();
  await wb.xlsx.load(await buildWorkbook(evil).xlsx.writeBuffer());
  const c = wb.getWorksheet('Detailed Issues')!.getCell(2, 4);
  expect(c.type).toBe(ExcelJS.ValueType.String);
});

it('builds PDFs for full and empty scans', () => {
  expect(buildPdf(scan).getNumberOfPages()).toBeGreaterThan(1);
  const empty = structuredClone(scan);
  Object.assign(empty.details, { findings: [], uatCases: [], engines: [] });
  Object.assign(empty.summary, tally([], {}), { projectName: 'プロジェクト'.repeat(20) });
  expect(buildPdf(empty).output('arraybuffer').byteLength).toBeGreaterThan(1000);
  expect(latin('“a” → b… ✓')).toBe('"a" -> b... ?');
});

it('updates scores as issues are resolved', () => {
  const { findings } = scan.details;
  expect(statusOf(findings.find((f) => f.likelyFalsePositive)!, {})).toBe('Ignored');
  const all = tally(findings, {});
  const fixed = tally(findings, Object.fromEntries(findings.filter((f) => f.severity === 'Critical').map((f) => [f.id, 'Fixed' as const])));
  expect(all.severityCounts.Critical).toBe(4);
  expect(fixed.severityCounts.Critical).toBe(0);
  expect(fixed.healthScore).toBeGreaterThan(all.healthScore);
});

it('never puts code excerpts in cloud documents, and fits the size limit', async () => {
  const { prepareDetails } = await import('../src/services/firestoreStore');
  const small = prepareDetails(scan.details);
  expect(JSON.stringify(small.doc)).not.toContain('calculateTotalCents');
  expect(small.fixes.F_001!.after).toContain('calculateTotalCents');
  expect(small.doc.omittedFindings).toBe(0);
  const huge = { ...scan.details, findings: Array.from({ length: 3000 }, (_, i) => ({ ...scan.details.findings[0]!, id: `F_${i}`, explanation: 'x'.repeat(500) })) };
  const { doc } = prepareDetails(huge);
  expect(JSON.stringify(doc).length).toBeLessThan(800_000);
  expect(doc.omittedFindings + doc.findings.length).toBe(3000);
});

it('pairs changed lines side by side', () => {
  const rows = sideBySide('a\nb\nc', 'a\nB\nB2\nc', 10);
  expect(rows.map((r) => [r.left.line, r.left.kind, r.right.line, r.right.kind])).toEqual([[10, 'same', 10, 'same'], [11, 'removed', 11, 'added'], [null, 'blank', 12, 'added'], [12, 'same', 13, 'same']]);
});

it('labels the scan mode in Excel and PDF, in both modes', async () => {
  const fixed = demoScans().find((s) => s.summary.aiProvider === null)!;
  expect(fixed.details.findings.every((f) => f.source !== 'ai')).toBe(true);
  for (const [s, label] of [[fixed, 'Static Only'], [scan, 'AI: Anthropic Claude']] as const) {
    const wb = new ExcelJS.Workbook();
    await wb.xlsx.load(await buildWorkbook(s).xlsx.writeBuffer());
    const cells: unknown[] = [];
    wb.getWorksheet('Executive Summary')!.eachRow((row) => { if (row.getCell(1).value === 'Scan mode') cells.push(row.getCell(2).value); });
    expect(cells).toEqual([label]);
    expect(wb.worksheets).toHaveLength(13);
    expect(buildPdf(s).output()).toContain(`(${label})`);
  }
});

it('puts coverage and module figures in Excel and PDF', () => {
  const wb = buildWorkbook(scan);
  const names = wb.getWorksheet('Module Breakdown')!.getColumn(2).values;
  for (const area of [...scan.details.project!.modules, ...scan.details.project!.folders]) expect(names).toContain(area.name);
  expect(JSON.stringify(wb.getWorksheet('Project Coverage')!.getSheetValues())).toContain('/api/coupons/apply');
  expect(JSON.stringify(wb.getWorksheet('Executive Summary')!.getSheetValues())).toContain('61/61 source files');
  expect(wb.getWorksheet('Detailed Issues')!.getCell(2, 16).value).toBe(scan.details.findings[0]!.module);
  expect(buildPdf(scan).output()).toContain('(Project coverage)');
  const old = structuredClone(scan);
  delete old.details.project;
  expect(buildWorkbook(old).worksheets).toHaveLength(13);
  expect(buildPdf(old).getNumberOfPages()).toBeGreaterThan(0);
});

it('counts every unresolved finding in exactly one module and one folder', () => {
  const s = structuredClone(scan);
  const open = () => s.details.findings.filter((f) => !['Fixed', 'Ignored'].includes(statusOf(f, s.details.findingStatus))).length;
  for (const status of [undefined, 'Fixed' as const]) {
    if (status) s.details.findingStatus = { F_001: status, F_002: status };
    for (const kind of ['module', 'folder'] as const) {
      const rows = areaRows(s, kind);
      expect(rows.reduce((n, r) => n + r.findings, 0)).toBe(open());
      for (const r of rows) expect(s.details.findings.filter(inArea(s.details, kind, r.name)).length).toBeGreaterThanOrEqual(r.findings);
    }
  }
  expect(folderFor('server/routes/a.ts', [{ name: 'server', files: 1, lines: 1 }, { name: 'server/routes', files: 1, lines: 1 }])).toBe('server/routes');
});

it('shortens a very large project for the cloud, and says so', async () => {
  const { prepareDetails } = await import('../src/services/firestoreStore');
  const big = structuredClone(scan.details);
  big.endpoints = Array.from({ length: 2000 }, (_, i) => ({ ...big.endpoints[0]!, path: `/api/${'x'.repeat(200)}/${i}` }));
  big.uatCases = Array.from({ length: 400 }, (_, i) => ({ ...big.uatCases[0]!, id: `UAT_${i}`, scenario: 'x'.repeat(2000) }));
  const { doc } = prepareDetails(big);
  expect(new Blob([JSON.stringify(doc)]).size).toBeLessThanOrEqual(800_000);
  expect(doc.findings.length).toBe(big.findings.length);
  expect(doc.engines.at(-1)).toMatchObject({ id: 'storage', state: 'partial' });
});

it('upgrades scans saved before providers were recorded', async () => {
  const old = structuredClone(scan) as unknown as { summary: Record<string, unknown>; details: { findings: { source: string }[]; engines: { id: string }[] } };
  old.summary.isDemo = false;
  delete old.summary.aiProvider;
  delete old.summary.aiModel;
  for (const f of old.details.findings) if (f.source === 'ai') f.source = 'claude';
  for (const e of old.details.engines) if (e.id === 'ai') e.id = 'claude';
  vi.stubGlobal('localStorage', { getItem: () => JSON.stringify([old]), setItem: () => undefined });
  const { createLocalStore } = await import('../src/services/scanStore');
  const store = createLocalStore();
  expect((await store.list())[0]).toMatchObject({ aiProvider: 'Anthropic Claude', aiModel: null });
  expect((await store.details(scan.summary.scanId))!.findings[0]!.source).toBe('ai');
  vi.unstubAllGlobals();
});
