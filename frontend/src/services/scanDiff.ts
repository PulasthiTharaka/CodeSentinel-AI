import type { Finding, FullScan, ScanDetails } from '../types';
import { SEVERITY_WEIGHT, isUnresolved, statusOf } from './scoring';

export interface DiffItem { finding: Finding; /** Marked as fixed earlier, and found again. */ cameBack?: boolean }
export interface ScanDiff {
  added: DiffItem[];
  fixed: DiffItem[];
  unchanged: DiffItem[];
  score: { before: number; after: number; delta: number };
  /** Findings of checks that ran in only one of the scans, so they prove nothing. */
  notCompared: number;
  notes: string[];
}

/** Text that stays the same when code moves or a package gets a new patch version. */
const stem = (title: string) => title.replace(/@\d[\w.+-]*/g, '').replace(/\s+/g, ' ').trim().toLowerCase();
export const baseKey = (f: Finding): string => `${f.file}|${f.cwe ?? f.category}|${stem(f.title)}`;

/** Findings by a key without line numbers. Repeats in one file are told apart by their order. */
export function keyed(findings: Finding[]): Map<string, Finding> {
  const count = new Map<string, number>();
  const result = new Map<string, Finding>();
  for (const f of [...findings].sort((a, b) => a.line - b.line)) {
    const key = baseKey(f);
    const n = (count.get(key) ?? 0) + 1;
    count.set(key, n);
    result.set(`${key}|${n}`, f);
  }
  return result;
}

const ENGINE: Partial<Record<Finding['source'], [id: string, name: string]>> = { ai: ['ai', 'the AI audit'], dast: ['live', 'the live app check'], 'npm-audit': ['npm-audit', 'npm audit'], semgrep: ['semgrep', 'Semgrep'], gitleaks: ['gitleaks', 'Gitleaks'] };
const ran = (d: ScanDetails, id: string) => d.engines.some((e) => e.id === id && (e.state === 'ok' || e.state === 'partial'));
const bySeverity = (a: DiffItem, b: DiffItem) => SEVERITY_WEIGHT[b.finding.severity] - SEVERITY_WEIGHT[a.finding.severity] || a.finding.file.localeCompare(b.finding.file);

export function compareScans(before: FullScan, after: FullScan): ScanDiff {
  const [a, b] = [before.details, after.details];
  const uneven = Object.entries(ENGINE).filter(([, [id]]) => ran(a, id) !== ran(b, id));
  const skip = new Set(uneven.map(([source]) => source));
  // All findings take part in the matching: the AI's version of a finding may have replaced the static one.
  const [old, now] = [keyed(a.findings), keyed(b.findings)];
  const pairs = new Map<Finding, Finding>();
  for (const [key, f] of now) { const match = old.get(key); if (match) pairs.set(f, match); }

  // An AI words the same problem differently each time, so place and weakness decide for its results.
  // The same holds for a tool that ran only once, because its version replaces the built-in one.
  const loose = (f: Finding) => f.source === 'ai' || skip.has(f.source);
  const taken = new Set(pairs.values());
  for (const f of now.values()) {
    if (pairs.has(f) || f.cwe === null) continue;
    const near = [...old.values()].filter((o) => !taken.has(o) && o.file === f.file && o.cwe === f.cwe && (loose(o) || loose(f))).sort((x, y) => Math.abs(x.line - f.line) - Math.abs(y.line - f.line))[0];
    if (near) { pairs.set(f, near); taken.add(near); }
  }

  const added: DiffItem[] = [];
  const fixed: DiffItem[] = [];
  const unchanged: DiffItem[] = [];
  let skipped = 0;
  for (const f of now.values()) {
    const match = pairs.get(f);
    const wasOpen = match && isUnresolved(statusOf(match, a.findingStatus));
    if (!isUnresolved(statusOf(f, b.findingStatus))) {
      // Still in the code, but a person marked it as fixed in the newer scan.
      if (wasOpen && b.findingStatus[f.id] === 'Fixed') fixed.push({ finding: f });
    } else if (!match) {
      if (skip.has(f.source)) skipped++;
      else added.push({ finding: f });
    }
    else if (a.findingStatus[match.id] === 'Fixed') added.push({ finding: f, cameBack: true });
    else unchanged.push({ finding: f });
  }
  for (const f of old.values()) {
    if (taken.has(f) || !isUnresolved(statusOf(f, a.findingStatus))) continue;
    if (skip.has(f.source)) skipped++;
    else fixed.push({ finding: f });
  }

  const notes: string[] = [];
  if (uneven.length) notes.push(`These checks ran in only one of the scans, so what only they found is left out: ${uneven.map(([, [, name]]) => name).join(', ')}. The scores still include them.`);
  if (a.omittedFindings || b.omittedFindings || a.shortened || b.shortened) notes.push('One of the scans was too large for its cloud record, so some low-priority findings are missing here.');
  const [from, to] = [before.summary.healthScore, after.summary.healthScore];
  return { added: added.sort(bySeverity), fixed: fixed.sort(bySeverity), unchanged: unchanged.sort(bySeverity), score: { before: from, after: to, delta: to - from }, notCompared: skipped, notes };
}

export const signed = (n: number): string => (n > 0 ? `+${n}` : String(n));
