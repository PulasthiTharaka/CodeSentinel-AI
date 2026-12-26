import type { Category, Finding, FullScan, QualityIssue, Severity } from '../types';
import { owaspMatrix } from './owasp';
import { isUnresolved, SEVERITY_WEIGHT, statusOf } from './scoring';

export interface SubScore {
  key: string;
  label: string;
  /** 0-100, or null when the scan had nothing to judge. */
  score: number | null;
  detail: string;
}

/** Same curve as the health score, so the numbers can be compared. */
const decay = (load: number, scale: number): number => Math.round(100 * Math.exp(-load / scale));
const issueLoad = (issues: QualityIssue[]) => issues.reduce((n, i) => n + SEVERITY_WEIGHT[i.severity], 0);
const count = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`;

export function scorecard({ details: d }: FullScan): SubScore[] {
  const open = d.findings.filter((f) => isUnresolved(statusOf(f, d.findingStatus)));
  const from = (...categories: Category[]) => open.filter((f) => categories.includes(f.category));
  const findingScore = (list: Finding[]) => {
    const score = decay(list.reduce((n, f) => n + SEVERITY_WEIGHT[f.severity] * (f.confidence / 100), 0), 60);
    return list.some((f) => f.severity === 'Critical') ? Math.min(score, 60) : score;
  };
  const security = from('Security', 'Dependencies');
  const resilience = from('Logic/Edge Cases', 'AI-Generated Smells');
  const performance = from('Performance');

  const checked = owaspMatrix(d).filter((r) => r.status !== 'Not checked');
  const points = checked.reduce((n, r) => n + { Pass: 1, Warning: 0.6, Fail: 0, 'Not checked': 0 }[r.status], 0);
  const failing = checked.filter((r) => r.status === 'Fail').length;

  const a11y = d.accessibility;
  const hygiene = d.hygiene;
  const m = hygiene?.metrics;
  // Existing tests count most. Written and executed UAT cases cover the rest.
  const ratio = m && m.codeFiles ? Math.min(1, m.testFiles / (m.codeFiles * 0.2)) : 0;
  const executed = d.uatCases.length ? d.uatCases.filter((c) => c.status !== 'Pending').length / d.uatCases.length : 0;

  return [
    { key: 'security', label: 'Security', score: findingScore(security), detail: security.length ? `${count(security.length, 'unresolved finding')}, including packages` : 'No unresolved findings' },
    { key: 'resilience', label: 'AI-Bug Resilience', score: findingScore(resilience), detail: resilience.length ? `${count(resilience.length, 'logic flaw')} or AI smells` : 'No logic flaws or AI smells found' },
    { key: 'owasp', label: 'OWASP Readiness', score: Math.round((points / checked.length) * 100), detail: failing ? `${failing} of ${checked.length} categories fail` : 'No category fails' },
    { key: 'a11y', label: 'Accessibility', score: a11y?.elementsChecked ? decay(issueLoad(a11y.issues), 60) : null, detail: !a11y ? 'Scan again to check this' : a11y.elementsChecked ? count(a11y.totalIssues, 'issue') : 'No interface files found' },
    { key: 'hygiene', label: 'Performance & Hygiene', score: hygiene ? decay(issueLoad(hygiene.issues) + performance.reduce((n, f) => n + SEVERITY_WEIGHT[f.severity], 0), 40) : null, detail: hygiene ? count(hygiene.totalIssues + performance.length, 'issue') : 'Scan again to check this' },
    { key: 'tests', label: 'Test Coverage Readiness', score: m ? Math.round(ratio * 50 + (m.testCommand ? 10 : 0) + (d.uatCases.length ? 20 : 0) + executed * 20) : null,
      detail: m ? `${count(m.testFiles, 'test file')} for ${count(m.codeFiles, 'code file')}, ${Math.round(executed * 100)}% of UAT cases run` : 'Scan again to check this' },
  ];
}

export interface TopRisk { finding: Finding; places: number }

/** The worst distinct problems. Repeats of one problem share a line, since they share a fix. */
export function topRisks({ details: d }: FullScan, limit = 5): TopRisk[] {
  const rank: Record<Severity, number> = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
  const groups = new Map<string, TopRisk>();
  const open = d.findings.filter((f) => isUnresolved(statusOf(f, d.findingStatus)))
    .sort((a, b) => rank[a.severity] - rank[b.severity] || b.confidence - a.confidence);
  for (const f of open) {
    const key = f.title.replace(/ on (?:GET|POST|PUT|PATCH|DELETE) \S+$/, '');
    const group = groups.get(key);
    if (group) group.places++;
    else groups.set(key, { finding: f, places: 1 });
  }
  return [...groups.values()].slice(0, limit);
}
