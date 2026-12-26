import type { FullScan, IssueStatus } from '../types';
import type { LiveResult } from './api';
import { tally } from './scoring';

const RANK = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 } as const;

/** Put the results of a live check into a scan. A repeated check replaces the last one and keeps decisions about the same result. */
export function mergeLive({ summary, details: d }: FullScan, { report, status, findings }: LiveResult): FullScan {
  const old = d.findings.filter((f) => f.source === 'dast');
  const decided = new Map(old.flatMap((f) => (d.findingStatus[f.id] ? [[`${f.title}|${f.file}`, d.findingStatus[f.id]!] as const] : [])));
  const gone = new Set(old.map((f) => f.id));
  const findingStatus: Record<string, IssueStatus> = Object.fromEntries(Object.entries(d.findingStatus).filter(([id]) => !gone.has(id)));
  for (const f of findings) {
    const before = decided.get(`${f.title}|${f.file}`);
    // Found again, so "Fixed" was too early.
    if (before && before !== 'Fixed') findingStatus[f.id] = before;
  }
  const all = [...d.findings.filter((f) => f.source !== 'dast'), ...findings].sort((a, b) => RANK[a.severity] - RANK[b.severity] || b.confidence - a.confidence);
  return {
    summary: { ...summary, ...tally(all, findingStatus) },
    details: { ...d, findings: all, findingStatus, live: report, engines: [...d.engines.filter((e) => e.id !== 'live'), status] },
  };
}
