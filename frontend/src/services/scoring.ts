import { CATEGORIES, SEVERITIES, type Category, type Finding, type FullScan, type IssueStatus, type ScanResult, type ScanSummary, type Severity } from '../types';

/** Keep in sync with backend/src/services/scoring.ts. */
export const SEVERITY_WEIGHT: Record<Severity, number> = { Critical: 15, High: 7, Medium: 2.5, Low: 0.7, Info: 0 };

/** The backend marks likely false positives; they start as Ignored so they can be reviewed. */
export const statusOf = (f: Finding, status: Record<string, IssueStatus>): IssueStatus =>
  status[f.id] ?? (f.likelyFalsePositive ? 'Ignored' : 'Open');

/** Too serious for an AI to dismiss. Keep in sync with backend/src/services/scanManager.ts. */
export const isLocked = (f: Finding): boolean => f.source !== 'ai' && (f.severity === 'Critical' || f.source === 'secrets' || f.source === 'gitleaks' || f.cwe === 'CWE-798');
/** Scans made before the lock existed let the AI drop these from the score. */
export const lockFindings = (findings: Finding[]): Finding[] => findings.map(({ likelyFalsePositive, ...f }) =>
  likelyFalsePositive === undefined ? f : isLocked(f) && likelyFalsePositive ? { ...f, aiDisputed: true } : { ...f, likelyFalsePositive });
/** The AI called it a false positive, and nobody has decided yet. */
export const awaitsDecision = (f: Finding, status: Record<string, IssueStatus>): boolean => f.aiDisputed === true && status[f.id] === undefined;
export const DISPUTE = 'AI-Reviewed: Dispute';

export const isUnresolved = (s: IssueStatus): boolean => s === 'Open' || s === 'In Progress';

/** Score and counts over unresolved findings, so triage moves the numbers. */
export function tally(findings: Finding[], status: Record<string, IssueStatus>) {
  const severityCounts = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  const categoryCounts = Object.fromEntries(CATEGORIES.map((c) => [c, 0])) as Record<Category, number>;
  let load = 0;
  for (const f of findings) {
    if (!isUnresolved(statusOf(f, status))) continue;
    severityCounts[f.severity]++;
    categoryCounts[f.category]++;
    load += SEVERITY_WEIGHT[f.severity] * (f.confidence / 100);
  }
  const raw = Math.round(100 * Math.exp(-load / 60));
  return { severityCounts, categoryCounts, healthScore: severityCounts.Critical ? Math.min(raw, 60) : raw };
}

export const riskScore = (s: Pick<ScanSummary, 'healthScore'>): number => 100 - s.healthScore;
export const totalFindings = (s: Pick<ScanSummary, 'severityCounts'>): number => Object.values(s.severityCounts).reduce((a, b) => a + b, 0);

export function scoreLabel(health: number): { label: string; tone: 'good' | 'medium' | 'high' | 'critical' } {
  if (health >= 85) return { label: 'Healthy', tone: 'good' };
  if (health >= 65) return { label: 'Needs attention', tone: 'medium' };
  if (health >= 40) return { label: 'At risk', tone: 'high' };
  return { label: 'Critical risk', tone: 'critical' };
}

export function toFullScan(r: ScanResult, isDemo = false): FullScan {
  return {
    summary: {
      scanId: r.scanId, projectName: r.projectName, sourceType: r.sourceType, createdAt: r.createdAt, summary: r.summary,
      ...tally(r.findings, {}), uatCount: r.uatCases.length, aiProvider: r.aiProvider, aiModel: r.aiModel, isDemo,
    },
    details: {
      scanId: r.scanId, durationMs: r.durationMs, fileStats: r.fileStats, findings: r.findings, findingStatus: {},
      endpoints: r.endpoints, forms: r.forms, uatCases: r.uatCases, engines: r.engines, accessibility: r.accessibility, hygiene: r.hygiene, project: r.project, omittedFindings: 0,
      ...(r.live && { live: r.live }), ...(r.patch && { patch: r.patch }),
    },
  };
}
