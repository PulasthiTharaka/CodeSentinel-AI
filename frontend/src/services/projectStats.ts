import { SEVERITIES, type AreaStat, type FullScan, type ScanDetails, type Severity } from '../types';
import { owaspOf } from './owasp';
import { isUnresolved, SEVERITY_WEIGHT, statusOf } from './scoring';

export type AreaKind = 'module' | 'folder';
export interface AreaRow extends AreaStat {
  /** Unresolved findings by severity. */
  severities: Record<Severity, number>;
  findings: number;
  /** 0-100, on the same scale as the health score of the project. */
  score: number;
  security: number;
  logic: number;
  owasp: number;
  accessibility: number;
  hygiene: number;
}

/** Folder of the report that holds a file: the longest match, so nested rows are not counted twice. */
export function folderFor(file: string, folders: AreaStat[]): string {
  if (/^https?:/.test(file)) return 'Live app';
  let best = '';
  for (const { name } of folders) if (name.length > best.length && file.startsWith(`${name}/`)) best = name;
  return best || '(root)';
}

const areaOf = (kind: AreaKind, item: { file: string; module?: string }, folders: AreaStat[]) => (kind === 'module' ? item.module ?? 'App core' : folderFor(item.file, folders));

export const inArea = (d: ScanDetails, kind: AreaKind, name: string) => (item: { file: string; module?: string }): boolean => areaOf(kind, item, d.project?.folders ?? []) === name;

/** One row per module or folder. Follows triage, because it counts unresolved findings only. */
export function areaRows({ details: d }: FullScan, kind: AreaKind): AreaRow[] {
  const areas = kind === 'module' ? d.project?.modules : d.project?.folders;
  if (!areas) return [];
  const folders = d.project!.folders;
  const rows = new Map<string, AreaRow>();
  const load = new Map<string, number>();
  const categories = new Map<string, Set<string>>();
  const row = (name: string): AreaRow => {
    let r = rows.get(name);
    if (!r) rows.set(name, (r = { name, files: 0, lines: 0, severities: Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>, findings: 0, score: 100, security: 0, logic: 0, owasp: 0, accessibility: 0, hygiene: 0 }));
    return r;
  };
  for (const a of areas) Object.assign(row(a.name), { files: a.files, lines: a.lines });
  for (const f of d.findings) {
    if (!isUnresolved(statusOf(f, d.findingStatus))) continue;
    const name = areaOf(kind, f, folders);
    const r = row(name);
    r.findings++;
    r.severities[f.severity]++;
    if (f.category === 'Security' || f.category === 'Dependencies') r.security++;
    if (f.category === 'Logic/Edge Cases' || f.category === 'AI-Generated Smells') r.logic++;
    load.set(name, (load.get(name) ?? 0) + SEVERITY_WEIGHT[f.severity] * (f.confidence / 100));
    const o = owaspOf(f);
    if (o) categories.set(name, (categories.get(name) ?? new Set()).add(o));
  }
  for (const i of d.accessibility?.issues ?? []) row(areaOf(kind, i, folders)).accessibility++;
  for (const i of d.hygiene?.issues ?? []) row(areaOf(kind, i, folders)).hygiene++;
  for (const r of rows.values()) {
    const raw = Math.round(100 * Math.exp(-(load.get(r.name) ?? 0) / 60));
    r.score = r.severities.Critical ? Math.min(raw, 60) : raw;
    r.owasp = categories.get(r.name)?.size ?? 0;
  }
  return [...rows.values()].sort((a, b) => a.score - b.score || b.findings - a.findings || b.lines - a.lines);
}

/** Coverage figures in one wording for the page, Excel and PDF. */
export function coverageFacts(d: ScanDetails): [label: string, value: string][] {
  const p = d.project;
  if (!p) return [];
  const { coverage: c, links: l } = p;
  const n = (x: number) => x.toLocaleString();
  const notOpened = c.skipped.reduce((sum, s) => sum + s.folders, 0);
  return [
    ['Structure', p.structure],
    ['Stack', p.stack.join(', ') || 'Not detected'],
    ['Files found', `${n(c.found)}${notOpened ? `, and ${n(notOpened)} folders left unopened` : ''}`],
    ['Files scanned', `${n(c.scanned)}, of which ${n(c.sourceFiles)} are source code`],
    ['Files skipped', n(c.found - c.scanned)],
    ['AI deep audit', c.ai ? `${n(c.ai.audited)} of ${n(c.ai.eligible)} source files, ${n(c.ai.highRiskAudited)} of ${n(c.ai.highRisk)} high-risk files, ${n(c.ai.requests)} requests` : 'Not used'],
    ['API calls matched to a route', l.apiCalls ? `${n(l.matched)} of ${n(l.apiCalls)}` : 'No API calls found'],
    ['Routes never called', n(l.uncalledRoutes)],
  ];
}
