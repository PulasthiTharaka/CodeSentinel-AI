import { jsPDF } from 'jspdf';
import autoTable, { type CellHookData } from 'jspdf-autotable';
import { CATEGORIES, SEVERITIES, type FullScan, type Severity } from '../types';
import { fileSafe, formatDate } from './format';
import { scanModeDetail, scanModeLabel } from './scanMode';
import { owaspMatrix } from './owasp';
import { areaRows, coverageFacts } from './projectStats';
import { scorecard, topRisks } from './scorecard';
import { awaitsDecision, DISPUTE, isUnresolved, scoreLabel, statusOf } from './scoring';

type RGB = [number, number, number];
const INK: RGB = [22, 27, 34];
const MUTED: RGB = [88, 98, 111];
const LINE: RGB = [214, 220, 227];
const NAVY: RGB = [31, 58, 95];
const COLOR: Record<Severity, RGB> = { Critical: [176, 16, 42], High: [227, 106, 30], Medium: [212, 170, 0], Low: [37, 125, 224], Info: [120, 130, 142] };
const TONE = { good: [0, 128, 30], medium: [184, 122, 0], high: [214, 92, 38], critical: [176, 16, 42] } satisfies Record<string, RGB>;

/** The built-in PDF fonts cover Latin-1 only; map common punctuation and mark the rest. */
export const latin = (s: string): string => s
  .replace(/[\u2018\u2019]/g, "'").replace(/[\u201C\u201D]/g, '"').replace(/[\u2013\u2014]/g, '-').replace(/\u2026/g, '...').replace(/[\u2192\u23CE]/g, '->').replace(/\u2022/g, '-')
  .replace(/[^\n\x20-\x7E\xA0-\xFF]/g, '?');

const PAGE = { w: 210, h: 297, m: 18 };
const WIDTH = PAGE.w - PAGE.m * 2;

/** A ring drawn as thin wedges, so the chart stays sharp vector art. */
function donut(doc: jsPDF, cx: number, cy: number, r: number, counts: Record<Severity, number>): void {
  const total = SEVERITIES.reduce((n, s) => n + counts[s], 0);
  const wedge = (from: number, to: number, color: RGB) => {
    doc.setFillColor(...color);
    const step = Math.PI / 90;
    for (let a = from; a < to; a += step) {
      const b = Math.min(to, a + step + 0.005);
      doc.triangle(cx, cy, cx + r * Math.sin(a), cy - r * Math.cos(a), cx + r * Math.sin(b), cy - r * Math.cos(b), 'F');
    }
  };
  if (!total) wedge(0, Math.PI * 2, LINE);
  let angle = 0;
  for (const s of SEVERITIES) {
    if (!counts[s]) continue;
    const next = angle + (counts[s] / total) * Math.PI * 2;
    wedge(angle, next, COLOR[s]);
    angle = next;
  }
  doc.setFillColor(255, 255, 255).circle(cx, cy, r * 0.66, 'F');
  doc.setFont('helvetica', 'bold').setFontSize(18).setTextColor(...INK).text(String(total), cx, cy + 1, { align: 'center' });
  doc.setFont('helvetica', 'normal').setFontSize(7.5).setTextColor(...MUTED).text('unresolved', cx, cy + 5.5, { align: 'center' });
}

export function buildPdf(scan: FullScan): jsPDF {
  const { summary: s, details: d } = scan;
  const doc = new jsPDF({ unit: 'mm', format: 'a4' });
  const { m } = PAGE;
  let y = m;
  const need = (height: number) => { if (y + height > PAGE.h - 20) { doc.addPage(); y = m; } };
  const heading = (text: string) => {
    need(26);
    doc.setFont('helvetica', 'bold').setFontSize(13).setTextColor(...INK).text(text, m, y);
    y += 6;
  };
  const para = (text: string, size = 10, color: RGB = INK) => {
    doc.setFont('helvetica', 'normal').setFontSize(size).setTextColor(...color);
    const step = size * 0.48;
    for (const line of doc.splitTextToSize(latin(text), WIDTH) as string[]) { need(step); doc.text(line, m, y); y += step; }
  };

  doc.setFont('helvetica', 'normal').setFontSize(10).setTextColor(...MUTED).text('Executive audit report', m, y + 2);
  y += 11;
  doc.setFont('helvetica', 'bold').setFontSize(22).setTextColor(...INK);
  const title = (doc.splitTextToSize(latin(s.projectName), WIDTH) as string[]).slice(0, 2);
  doc.text(title, m, y);
  y += title.length * 9 - 2;
  para(`Scanned ${formatDate(s.createdAt)}. ${d.fileStats.scanned} files, ${d.fileStats.totalLines} lines.${s.isDemo ? ' This report uses sample data.' : ''}`, 10, MUTED);
  y += 2;
  const badge = latin(scanModeLabel(s));
  doc.setFont('helvetica', 'bold').setFontSize(9);
  const badgeWidth = doc.getTextWidth(badge) + 6;
  doc.setFillColor(...(s.aiProvider ? NAVY : MUTED)).roundedRect(m, y - 1, badgeWidth, 6, 1, 1, 'F');
  doc.setTextColor(255, 255, 255).text(badge, m + 3, y + 3.1);
  doc.setFont('helvetica', 'normal').setTextColor(...MUTED).text((doc.splitTextToSize(latin(scanModeDetail(s)), WIDTH - badgeWidth - 4) as string[])[0]!, m + badgeWidth + 3, y + 3.1);
  y += 12;

  const { label, tone } = scoreLabel(s.healthScore);
  doc.setFont('helvetica', 'bold').setFontSize(34).setTextColor(...TONE[tone]).text(String(s.healthScore), m, y + 10);
  const scoreWidth = doc.getTextWidth(String(s.healthScore));
  doc.setFontSize(11).setTextColor(...INK).text(`${label}`, m + scoreWidth + 4, y + 5);
  doc.setFont('helvetica', 'normal').setFontSize(9).setTextColor(...MUTED).text('Health score out of 100', m + scoreWidth + 4, y + 10);
  y += 20;
  para(s.summary);
  y += 8;

  // Charts: severity ring on the left, category bars on the right.
  need(62);
  const top = y;
  doc.setFont('helvetica', 'bold').setFontSize(11).setTextColor(...INK).text('By severity', m, top).text('By category', m + 92, top);
  donut(doc, m + 19, top + 27, 18, s.severityCounts);
  SEVERITIES.forEach((sev, i) => {
    const ly = top + 16 + i * 6;
    doc.setFillColor(...COLOR[sev]).rect(m + 44, ly - 2.6, 3, 3, 'F');
    doc.setFont('helvetica', 'normal').setFontSize(9).setTextColor(...INK).text(sev, m + 49, ly).text(String(s.severityCounts[sev]), m + 74, ly, { align: 'right' });
  });
  const max = Math.max(1, ...CATEGORIES.map((c) => s.categoryCounts[c]));
  CATEGORIES.forEach((c, i) => {
    const by = top + 12 + i * 8;
    const w = (s.categoryCounts[c] / max) * 36;
    doc.setFont('helvetica', 'normal').setFontSize(9).setTextColor(...INK).text(c, m + 92, by);
    if (w > 0) doc.setFillColor(...COLOR.Low).rect(m + 130, by - 3.2, w, 4, 'F');
    doc.text(String(s.categoryCounts[c]), m + 130 + w + 2, by);
  });
  y = top + 58;

  const status = new Map(d.findings.map((f) => [f.id, statusOf(f, d.findingStatus)]));
  const open = d.findings.filter((f) => isUnresolved(status.get(f.id)!));
  const severe = open.filter((f) => f.severity === 'Critical' || f.severity === 'High');
  const tableStyle = {
    margin: { left: m, right: m, bottom: 20 }, theme: 'grid' as const,
    styles: { font: 'helvetica', fontSize: 8.5, cellPadding: 2.2, textColor: INK, lineColor: LINE, lineWidth: 0.2, overflow: 'linebreak' as const, valign: 'top' as const },
    headStyles: { fillColor: NAVY, textColor: 255, fontStyle: 'bold' as const }, rowPageBreak: 'avoid' as const,
  };
  const checkbox = (c: CellHookData) => { if (c.section === 'body' && c.column.index === 0) { doc.setDrawColor(...MUTED).setLineWidth(0.3).rect(c.cell.x + 2.4, c.cell.y + 2.6, 3.2, 3.2); } };
  const afterTable = () => { y = (doc as jsPDF & { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 10; };

  // Six bars in two columns, each with its number, so color is never the only signal.
  need(48);
  heading('Sub-scores');
  scorecard(scan).forEach((c, i) => {
    const x = m + (i % 2) * (WIDTH / 2 + 3);
    const w = WIDTH / 2 - 3;
    const cy = y + 2 + Math.floor(i / 2) * 12;
    doc.setFont('helvetica', 'normal').setFontSize(9).setTextColor(...INK).text(c.label, x, cy);
    doc.setFont('helvetica', c.score === null ? 'normal' : 'bold').setTextColor(...(c.score === null ? MUTED : INK)).text(c.score === null ? 'Not checked' : String(c.score), x + w, cy, { align: 'right' });
    doc.setFillColor(...LINE).rect(x, cy + 1.8, w, 1.8, 'F');
    if (c.score) doc.setFillColor(...TONE[scoreLabel(c.score).tone]).rect(x, cy + 1.8, (w * c.score) / 100, 1.8, 'F');
  });
  y += 44;

  if (d.project) {
    heading('Project coverage');
    para(d.project.coverage.statement);
    y += 2;
    const facts = coverageFacts(d);
    autoTable(doc, { ...tableStyle, startY: y, body: facts.map(([name, value]) => [name, latin(value)]), columnStyles: { 0: { cellWidth: 52, fontStyle: 'bold' } } });
    afterTable();

    heading('Modules');
    const modules = areaRows(scan, 'module');
    autoTable(doc, {
      ...tableStyle, startY: y, head: [['Module', 'Score', 'Files', 'Lines', 'Critical', 'High', 'Unresolved', 'Accessibility', 'Hygiene']],
      body: modules.slice(0, 25).map((r) => [latin(r.name), r.score, r.files, r.lines, r.severities.Critical, r.severities.High, r.findings, r.accessibility, r.hygiene].map(String)),
      columnStyles: Object.fromEntries(Array.from({ length: 8 }, (_, i) => [i + 1, { halign: 'right' as const }])),
      didParseCell: (c) => { if (c.section === 'head' && c.column.index > 0) c.cell.styles.halign = 'right'; },
    });
    afterTable();
    if (modules.length > 25) { para(`${modules.length - 25} more modules, and all folders, are listed in the Excel workbook.`, 9, MUTED); y += 5; }
  }

  const risks = topRisks(scan);
  heading(risks.length > 1 ? `Fix first: top ${risks.length} risks` : 'Fix first');
  if (!risks.length) { para('No unresolved findings.'); y += 6; } else {
    autoTable(doc, {
      ...tableStyle, startY: y, head: [['', 'Risk', 'What to do']],
      body: risks.map(({ finding: f, places }, i) => ['', latin(`${i + 1}. ${f.title}\n${f.severity}. ${f.file}:${f.line}${places > 1 ? ` and ${places - 1} more` : ''}`), latin(f.recommendation.slice(0, 400))]),
      columnStyles: { 0: { cellWidth: 8 }, 1: { cellWidth: 74 } }, didDrawCell: checkbox,
    });
    afterTable();
  }

  heading('OWASP Top 10 (2025)');
  const STATUS: Record<string, RGB> = { Pass: TONE.good, Warning: TONE.medium, Fail: TONE.critical, 'Not checked': MUTED };
  autoTable(doc, {
    ...tableStyle, startY: y, head: [['Category', 'Status', 'Open', 'Why']],
    body: owaspMatrix(d).map((o) => [`${o.id} ${o.name}`, o.status, String(o.findings.length), latin(o.why)]),
    columnStyles: { 0: { cellWidth: 50 }, 1: { cellWidth: 23, fontStyle: 'bold' }, 2: { cellWidth: 13, halign: 'right' } },
    didParseCell: (c) => { if (c.section === 'body' && c.column.index === 1) c.cell.styles.textColor = STATUS[c.cell.raw as string]!; },
  });
  afterTable();

  if (d.live) {
    heading('Live app check');
    para(`${d.live.target}, checked ${formatDate(d.live.checkedAt)}. ${d.live.requests} read-only requests.`, 9, MUTED);
    y += 2;
    const RESULT = { pass: 'Pass', fail: 'Fail', skipped: 'Not checked' } as const;
    autoTable(doc, {
      ...tableStyle, startY: y, head: [['Check', 'Result', 'Detail']], body: d.live.checks.map((c) => [c.name, RESULT[c.status], latin(c.detail)]),
      columnStyles: { 0: { cellWidth: 56 }, 1: { cellWidth: 26, fontStyle: 'bold' } }, didParseCell: (c) => { if (c.section === 'body' && c.column.index === 1) c.cell.styles.textColor = STATUS[c.cell.raw as string]!; },
    });
    afterTable();
  }

  const supply = d.project?.supplyChain;
  if (supply) {
    heading('Packages and licenses');
    const strict = supply.licenses.filter((l) => l.kind === 'copyleft' || l.kind === 'restricted');
    para(`${supply.packages} packages, read from the ${supply.basis}. ${supply.unpinned} loose versions, ${supply.deprecated} deprecated, ${supply.installScripts.length} with an install script. ${strict.length ? `Licenses to check before you sell or share the product: ${strict.map((l) => `${l.name} (${l.examples.join(', ')})`).join('; ')}.` : supply.packages ? 'No copyleft or restricted licenses.' : ''}`);
    y += 8;
  }

  heading('Critical and high findings');
  if (!severe.length) { para('No critical or high severity findings are unresolved.'); y += 6; } else {
    autoTable(doc, {
      ...tableStyle, startY: y, head: [['Severity', 'Finding', 'Why it matters', 'Status']],
      body: severe.slice(0, 25).map((f) => [f.severity, latin(`${f.title}\n${f.file}:${f.line}`), latin(`${f.explanation.slice(0, 500)}${awaitsDecision(f, d.findingStatus) ? `\n${DISPUTE}. ${f.reviewNote ?? ''}` : ''}`), status.get(f.id)!]),
      columnStyles: { 0: { cellWidth: 18, fontStyle: 'bold' }, 1: { cellWidth: 56 }, 3: { cellWidth: 20 } },
      didParseCell: (c) => { if (c.section === 'body' && c.column.index === 0) c.cell.styles.textColor = COLOR[c.cell.raw as Severity]; },
    });
    afterTable();
    if (severe.length > 25) { para(`${severe.length - 25} more are listed in the Excel workbook.`, 9, MUTED); y += 5; }
  }

  heading('Remediation checklist');
  if (!open.length) { para('Nothing left to fix.'); y += 6; } else {
    autoTable(doc, {
      ...tableStyle, startY: y, head: [['', 'Priority', 'Action', 'Where']],
      body: open.slice(0, 40).map((f) => ['', f.severity === 'Critical' ? 'Before release' : f.severity === 'High' ? 'This sprint' : 'Planned', latin(`${f.title}\n${f.recommendation.slice(0, 300)}`), latin(f.file)]),
      columnStyles: { 0: { cellWidth: 8 }, 1: { cellWidth: 25 }, 3: { cellWidth: 46 } },
      didDrawCell: checkbox,
    });
    afterTable();
    if (open.length > 40) { para(`${open.length - 40} lower-priority items are listed in the Excel workbook.`, 9, MUTED); y += 5; }
  }

  heading('Scope and limits');
  para(d.engines.map((e) => `${e.label}: ${e.message}`).join('\n'), 9);
  y += 3;
  para('Automated analysis can miss issues and can report false positives. It supports, and does not replace, a manual security review.', 9, MUTED);

  const pages = doc.getNumberOfPages();
  for (let i = 1; i <= pages; i++) {
    doc.setPage(i).setFont('helvetica', 'normal').setFontSize(8).setTextColor(...MUTED)
      .text(latin(`CodeSentinel AI - ${s.projectName.slice(0, 60)}`), m, PAGE.h - 10).text(`Page ${i} of ${pages}`, PAGE.w - m, PAGE.h - 10, { align: 'right' });
  }
  doc.setProperties({ title: latin(`Code audit: ${s.projectName}`), creator: 'CodeSentinel AI' });
  return doc;
}

export async function downloadPdf(scan: FullScan): Promise<void> {
  await buildPdf(scan).save(`${fileSafe(scan.summary.projectName)}-audit.pdf`, { returnPromise: true });
}
