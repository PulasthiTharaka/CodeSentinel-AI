import ExcelJS from 'exceljs';
import { CATEGORIES, ISSUE_STATUSES, SEVERITIES, type FullScan, type QualityIssue, type Severity } from '../types';
import { download, fileSafe, formatDateTime } from './format';
import { areaRows, coverageFacts, type AreaRow } from './projectStats';
import { hygieneMetrics } from './hygieneMetrics';
import { EDITIONS, owaspMatrix, owaspOf } from './owasp';
import { scanModeDetail, scanModeLabel, sourceLabel } from './scanMode';
import { scorecard, topRisks } from './scorecard';
import { awaitsDecision, DISPUTE, isUnresolved, riskScore, scoreLabel, statusOf, totalFindings } from './scoring';

const MIME = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
const FILL: Record<Severity, string> = { Critical: 'FFF6C9CA', High: 'FFFBDCCB', Medium: 'FFFCEBC2', Low: 'FFD3E5FA', Info: 'FFE6E9ED' };
const solid = (argb: string): ExcelJS.Fill => ({ type: 'pattern', pattern: 'solid', fgColor: { argb } });
/** Excel cells hold at most 32,767 characters. */
const cell = (s: string) => (s.length > 32_000 ? `${s.slice(0, 32_000)}\n[truncated]` : s);

type Col = [header: string, width: number];

function table(wb: ExcelJS.Workbook, name: string, cols: Col[], rows: (string | number)[][]): ExcelJS.Worksheet {
  const ws = wb.addWorksheet(name, { views: [{ state: 'frozen', ySplit: 1 }], pageSetup: { orientation: 'landscape', fitToPage: true, fitToWidth: 1, fitToHeight: 0 } });
  ws.columns = cols.map(([header, width]) => ({ header, width }));
  // Values are written as typed strings, so text starting with "=" can never run as a formula.
  for (const r of rows) ws.addRow(r.map((v) => (typeof v === 'string' ? cell(v) : v)));
  ws.eachRow((row) => { row.alignment = { vertical: 'top', wrapText: true }; });
  const head = ws.getRow(1);
  head.font = { bold: true, color: { argb: 'FFFFFFFF' } };
  head.fill = solid('FF1F3A5F');
  head.alignment = { vertical: 'middle', wrapText: true };
  head.height = 22;
  if (rows.length) ws.autoFilter = { from: { row: 1, column: 1 }, to: { row: rows.length + 1, column: cols.length } };
  return ws;
}

function colorSeverity(ws: ExcelJS.Worksheet, column: number): void {
  ws.eachRow((row, n) => {
    const fill = FILL[row.getCell(column).value as Severity];
    if (n > 1 && fill) row.getCell(column).fill = solid(fill);
  });
}

function dropdown(ws: ExcelJS.Worksheet, column: number, options: readonly string[], rows: number): void {
  for (let r = 2; r <= rows + 1; r++) ws.getCell(r, column).dataValidation = { type: 'list', allowBlank: false, formulae: [`"${options.join(',')}"`] };
}

function addUat(wb: ExcelJS.Workbook, { details }: FullScan): void {
  const ws = table(wb, 'UAT Test Cases', [['Test ID', 11], ['Module', 16], ['Type', 15], ['Scenario', 34], ['Preconditions', 32], ['Test Steps', 48], ['Expected Result', 42], ['Priority', 10], ['Status', 11], ['Tester', 16], ['Notes', 30]],
    details.uatCases.map((c) => [c.id, c.module, c.type, c.scenario, c.preconditions, c.steps.map((s, i) => `${i + 1}. ${s}`).join('\n'), c.expectedResult, c.priority, c.status, '', '']));
  dropdown(ws, 9, ['Pending', 'Pass', 'Fail'], details.uatCases.length);
}

const AREA_COLS: Col[] = [['Score', 9], ['Files', 9], ['Lines', 10], ['Unresolved', 12], ['Critical', 10], ['High', 9], ['Medium', 10], ['Low', 9], ['Info', 9], ['Security', 11], ['Logic and AI Smells', 14], ['OWASP Categories', 13], ['Accessibility', 14], ['Hygiene', 10]];
const areaCells = (r: AreaRow) => [r.score, r.files, r.lines, r.findings, r.severities.Critical, r.severities.High, r.severities.Medium, r.severities.Low, r.severities.Info, r.security, r.logic, r.owasp, r.accessibility, r.hygiene];

function addProject(wb: ExcelJS.Workbook, scan: FullScan): void {
  const p = scan.details.project;
  const missing = 'Not recorded. Scan the project again.';
  table(wb, 'Module Breakdown', [['Group', 10], ['Module or Folder', 38], ...AREA_COLS], p
    ? [...areaRows(scan, 'module').map((r) => ['Module', r.name, ...areaCells(r)]), ...areaRows(scan, 'folder').map((r) => ['Folder', r.name, ...areaCells(r)])] : [['', missing]]);
  const rows: (string | number)[][] = p ? [
    ['Coverage', 'Statement', p.coverage.statement, '', ''],
    ...coverageFacts(scan.details).map(([name, value]) => ['Project', name, value, '', '']),
    ...p.parts.map((x) => ['Part', x.path, `${x.kind}: ${x.stack.join(', ')}`, '', '']),
    ...p.coverage.languages.map((l) => ['Language', l.name, l.rules === undefined ? '' : `${l.rules} rules, ${l.findings ?? 0} findings`, l.files, l.lines]),
    ...p.coverage.skipped.map((g) => ['Skipped', g.reason, g.folders ? `${g.folders} folders not opened` : '', g.files, '']),
    ...(p.coverage.ai?.missedHighRisk ?? []).map((f) => ['High risk, not read by AI', f, '', '', '']),
    ...p.links.items.map((l) => ['API call', `${l.method} ${l.path}`, l.state === 'matched' ? `Answered by ${l.route}` : l.state === 'wrong-method' ? 'Wrong method' : 'No such route', '', `${l.file}:${l.line}`]),
    ...p.links.collections.map((c) => ['Firestore collection', c.name, c.rules ? 'Covered by a rule' : 'No matching rule', c.files, '']),
  ] : [['Project', missing, '', '', '']];
  table(wb, 'Project Coverage', [['Kind', 24], ['Name', 46], ['Detail', 60], ['Files', 10], ['Lines or Place', 40]], rows);

  const c = p?.supplyChain;
  const supply = scan.details.findings.filter((f) => f.source === 'supply-chain' || f.source === 'npm-audit' || f.source === 'registry-check');
  table(wb, 'Supply Chain', [['Kind', 20], ['Name', 46], ['Detail', 70], ['Packages', 11], ['Place', 36]], [
    ...(c ? [['Summary', 'Packages', `Read from the ${c.basis}`, c.packages, ''], ['Summary', 'Loose versions', '', c.unpinned, ''], ['Summary', 'Deprecated packages', '', c.deprecated, '']] : [['Summary', missing, '', '', '']]),
    ...(c?.licenses ?? []).map((l) => ['License', l.name, `${l.kind}. For example: ${l.examples.join(', ')}`, l.packages, '']),
    ...(c?.installScripts ?? []).map((name) => ['Install script', name, 'Runs its own script while it is installed', '', '']),
    ...supply.map((f) => [`${f.severity} finding`, f.title, f.recommendation, '', `${f.file}:${f.line}`]),
  ]);
  const live = scan.details.live;
  const RESULT = { pass: 'Pass', fail: 'Fail', skipped: 'Not checked' } as const;
  const checks = table(wb, 'Live App Check', [['Check', 34], ['Result', 14], ['Detail', 90]], live
    ? [['Address', '', live.target], ['Checked', '', formatDateTime(live.checkedAt)], ...live.checks.map((x) => [x.name, RESULT[x.status], x.detail])] : [['Not run', '', 'Enter the address of a running app on the New Scan or Load Testing page.']]);
  checks.eachRow((row) => { const v = row.getCell(2).value; if (v === 'Pass' || v === 'Fail') row.getCell(2).fill = solid(v === 'Pass' ? 'FFD5EFD9' : 'FFF6C9CA'); });
}

export function buildWorkbook(scan: FullScan): ExcelJS.Workbook {
  const { summary: s, details: d } = scan;
  const wb = new ExcelJS.Workbook();
  wb.creator = 'CodeSentinel AI';
  wb.created = new Date();
  const status = (id: string) => statusOf(d.findings.find((f) => f.id === id)!, d.findingStatus);

  const ws = wb.addWorksheet('Executive Summary');
  ws.columns = [{ width: 30 }, { width: 24 }, { width: 70 }];
  const heading = (text: string) => { ws.addRow([]); ws.addRow([text]).font = { bold: true, size: 13 }; };
  ws.addRow([`Code audit: ${s.projectName}`]).font = { bold: true, size: 18 };
  ws.addRow([`Scanned ${formatDateTime(s.createdAt)}${s.isDemo ? ' (sample data)' : ''}`]).font = { color: { argb: 'FF586270' } };
  heading('Key figures');
  const mode = ws.addRow(['Scan mode', scanModeLabel(s), scanModeDetail(s)]);
  mode.alignment = { wrapText: true, vertical: 'top' };
  Object.assign(mode.getCell(2), { font: { bold: true }, fill: solid(s.aiProvider ? 'FFD3E5FA' : 'FFE6E9ED') });
  ws.addRow(['Health score (0-100)', s.healthScore, scoreLabel(s.healthScore).label]);
  ws.addRow(['Risk score (0-100)', riskScore(s)]);
  ws.addRow(['Unresolved findings', totalFindings(s)]);
  ws.addRow(['All findings', d.findings.length]);
  ws.addRow(['UAT test cases', d.uatCases.length]);
  ws.addRow(['Files scanned', d.fileStats.scanned]);
  if (d.project) {
    ws.addRow(['Coverage', '', d.project.coverage.statement]).alignment = { wrapText: true, vertical: 'top' };
    heading('Project');
    for (const [name, value] of coverageFacts(d)) ws.addRow([name, '', value]).alignment = { wrapText: true, vertical: 'top' };
  }
  heading('Sub-scores (0-100)');
  for (const c of scorecard(scan)) ws.addRow([c.label, c.score ?? 'Not checked', c.detail]).getCell(2).alignment = { horizontal: 'right' };
  const risks = topRisks(scan);
  if (risks.length) {
    heading('Fix first');
    risks.forEach(({ finding: x, places }, i) => {
      const row = ws.addRow([`${i + 1}. ${x.severity}`, `${x.file}:${x.line}${places > 1 ? ` and ${places - 1} more` : ''}`, `${x.title}. ${x.recommendation}`]);
      row.alignment = { wrapText: true, vertical: 'top' };
      row.getCell(1).fill = solid(FILL[x.severity]);
    });
  }
  heading('Summary');
  const text = ws.addRow([s.summary]);
  ws.mergeCells(text.number, 1, text.number, 3);
  text.alignment = { wrapText: true, vertical: 'top' };
  text.height = Math.ceil(s.summary.length / 105 + 1) * 16;
  heading('Unresolved by severity');
  for (const sev of SEVERITIES) ws.addRow([sev, s.severityCounts[sev]]).getCell(1).fill = solid(FILL[sev]);
  heading('Unresolved by category');
  for (const c of CATEGORIES) ws.addRow([c, s.categoryCounts[c]]);
  heading('What ran');
  for (const e of d.engines) ws.addRow([e.label, e.state, e.message]).alignment = { wrapText: true, vertical: 'top' };

  const issues = table(wb, 'Detailed Issues', [['ID', 9], ['Severity', 11], ['Status', 13], ['Title', 38], ['Category', 20], ['CWE', 11], ['File', 34], ['Line', 8], ['Confidence %', 13], ['Explanation', 55], ['Recommendation', 48], ['Code Before', 55], ['Code After (Fix)', 55], ['Example Fix', 55], ['Found By', 18], ['Module', 18], ['AI Review', 50]],
    d.findings.map((f) => [f.id, f.severity, status(f.id), f.title, f.category, f.cwe ?? '', f.file, f.line, f.confidence, f.explanation, f.recommendation, f.fix?.before ?? '', f.fix?.after ?? '', f.exampleFix ?? '', sourceLabel(f.source, s.aiProvider), f.module ?? '',
      f.aiDisputed ? `${awaitsDecision(f, d.findingStatus) ? DISPUTE : `AI dispute, decided: ${status(f.id)}`}. ${f.reviewNote ?? ''}` : f.likelyFalsePositive ? `Likely false positive. ${f.reviewNote ?? ''}` : '']));
  colorSeverity(issues, 2);
  for (let r = 2; r <= d.findings.length + 1; r++) for (const c of [12, 13, 14]) issues.getCell(r, c).font = { name: 'Consolas', size: 9 };

  addUat(wb, scan);

  table(wb, 'Load Test Plan', [['Method', 10], ['Endpoint', 40], ['Defined In', 38], ['Sign-in Detected', 17], ['Suggested p95 Target (ms)', 25], ['Changes Data', 14], ['Module', 18]],
    d.endpoints.filter((e) => e.method !== 'PAGE').map((e) => [e.method, e.path, `${e.file}:${e.line}`, e.authHint ? 'Yes' : 'No', e.method === 'GET' ? 500 : 800, e.method === 'GET' ? 'No' : 'Yes', e.module ?? '']));

  const track = table(wb, 'Issue Status', [['ID', 9], ['Title', 50], ['Severity', 11], ['Status', 14], ['Resolved', 11], ['Owner', 18], ['Due Date', 14], ['Notes', 40]],
    d.findings.map((f) => [f.id, f.title, f.severity, status(f.id), isUnresolved(status(f.id)) ? 'No' : 'Yes', '', '', '']));
  colorSeverity(track, 3);
  dropdown(track, 4, ISSUE_STATUSES, d.findings.length);

  const matrix = EDITIONS.flatMap((edition) => owaspMatrix(d, edition).map((m) => ({ ...m, edition })));
  const owasp = table(wb, 'OWASP Matrix', [['Edition', 10], ['Category', 11], ['Name', 42], ['Status', 13], ['Unresolved', 12], ['Fixed or Ignored', 16], ['Finding IDs', 34], ['What Is Checked', 60], ['Why', 70]],
    matrix.map((m) => [Number(m.edition), `${m.id}:${m.edition}`, m.name, m.status, m.findings.length, m.resolved, m.findings.map((x) => x.id).join(', '), m.checks, m.why]));
  const STATUS_FILL = { Pass: 'FFD5EFD9', Warning: 'FFFCEBC2', Fail: 'FFF6C9CA', 'Not checked': 'FFE6E9ED' };
  matrix.forEach((m, i) => { owasp.getCell(i + 2, 4).fill = solid(STATUS_FILL[m.status]); });
  owasp.addRow([]);
  owasp.addRow(['Pass means that the checks which ran found nothing. It is not a certification.']).font = { italic: true, color: { argb: 'FF586270' } };

  const quality: Col[] = [['Severity', 11], ['Issue', 38], ['File', 40], ['Line', 8], ['Detail', 60], ['How to Fix', 60], ['Reference', 20]];
  const rows = (list: QualityIssue[]) => list.map((i) => [i.severity, i.rule, i.file, i.line, i.detail, i.recommendation, i.reference]);
  const a11y = table(wb, 'Accessibility', quality, d.accessibility?.issues.length ? rows(d.accessibility.issues)
    : [['Info', !d.accessibility ? 'Not checked. Scan the project again.' : d.accessibility.elementsChecked ? `No issues in ${d.accessibility.elementsChecked} elements` : 'No interface files found', '', '', '', '', '']]);
  colorSeverity(a11y, 1);

  const labels = new Map(matrix.filter((m) => m.edition === '2025').map((m) => [m.id, m.name]));
  const routes = d.endpoints.map((e) => {
    const related = d.findings.filter((x) => x.file === e.file && x.title.endsWith(` ${e.method} ${e.path}`) && isUnresolved(status(x.id)));
    return [e.method === 'PAGE' ? 'Page' : e.method, e.path, e.authHint ? 'Yes' : 'No', (e.bodyFields ?? []).join(', '), `${e.file}:${e.line}`, related.length, [...new Set(related.map((x) => labels.get(owaspOf(x) ?? '') ?? x.category))].join(', '), e.module ?? ''];
  });
  table(wb, 'API Endpoints', [['Method', 10], ['Path', 42], ['Sign-in Detected', 17], ['Body Fields', 40], ['Defined In', 40], ['Route Findings', 15], ['Risk Areas', 45], ['Module', 18]], routes);

  const m = d.hygiene?.metrics;
  const hygiene = table(wb, 'Hygiene Metrics', quality, d.hygiene ? rows(d.hygiene.issues) : [['Info', 'Not checked. Scan the project again.', '', '', '', '', '']]);
  colorSeverity(hygiene, 1);
  if (m) {
    hygiene.addRow([]);
    hygiene.addRow(['Metrics']).font = { bold: true, size: 13 };
    for (const [name, value] of hygieneMetrics(m)) hygiene.addRow(['', name, value]);
  }
  addProject(wb, scan);
  return wb;
}

export async function downloadExcel(scan: FullScan): Promise<void> {
  download(await buildWorkbook(scan).xlsx.writeBuffer(), `${fileSafe(scan.summary.projectName)}-audit.xlsx`, MIME);
}

export async function uatWorkbook(scan: FullScan): Promise<ArrayBuffer> {
  const wb = new ExcelJS.Workbook();
  addUat(wb, scan);
  return await wb.xlsx.writeBuffer() as ArrayBuffer;
}

export async function downloadUat(scan: FullScan): Promise<void> {
  download(await uatWorkbook(scan), `${fileSafe(scan.summary.projectName)}-uat.xlsx`, MIME);
}
