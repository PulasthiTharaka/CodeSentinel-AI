import { CATEGORIES, SEVERITIES, type Category, type Finding, type Severity } from '../types.js';

/** Keep in sync with frontend/src/services/scoring.ts. */
const WEIGHT: Record<Severity, number> = { Critical: 15, High: 7, Medium: 2.5, Low: 0.7, Info: 0 };

/** 0-100, higher is healthier. Any critical issue caps the score at 60. */
export function healthScore(findings: Finding[]): number {
  const open = findings.filter((f) => !f.likelyFalsePositive);
  const load = open.reduce((n, f) => n + WEIGHT[f.severity] * (f.confidence / 100), 0);
  const score = Math.round(100 * Math.exp(-load / 60));
  return open.some((f) => f.severity === 'Critical') ? Math.min(score, 60) : score;
}

export function countBy(findings: Finding[]) {
  const severityCounts = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  const categoryCounts = Object.fromEntries(CATEGORIES.map((c) => [c, 0])) as Record<Category, number>;
  for (const f of findings) {
    if (f.likelyFalsePositive) continue;
    severityCounts[f.severity]++;
    categoryCounts[f.category]++;
  }
  return { severityCounts, categoryCounts };
}

/** Most severe first. */
export const healthRank = (a: Pick<Finding, 'severity' | 'confidence'>, b: Pick<Finding, 'severity' | 'confidence'>): number =>
  SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || b.confidence - a.confidence;
