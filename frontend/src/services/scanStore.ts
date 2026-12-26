import { localDb } from './codeCache';
import { lockFindings, tally } from './scoring';
import type { FullScan, IssueStatus, ScanDetails, ScanSummary, UatCase, UatStatus } from '../types';

export type SummaryPatch = Pick<ScanSummary, 'severityCounts' | 'categoryCounts' | 'healthScore'>;

/** Where scans live: Firestore when signed in, otherwise this browser. Sample scans have their own store. */
export interface ScanStore {
  list(): Promise<ScanSummary[]>;
  details(scanId: string): Promise<ScanDetails | null>;
  save(scan: FullScan): Promise<void>;
  setFindingStatus(scanId: string, findingId: string, status: IssueStatus, summary: SummaryPatch): Promise<void>;
  setUatStatus(scanId: string, cases: UatCase[], caseId: string, status: UatStatus): Promise<void>;
  setUatCases(scanId: string, cases: UatCase[]): Promise<void>;
  remove(scanId: string): Promise<void>;
}

const KEY = 'cs-demo-scans-v1';
/** Earlier versions saved sample scans among the real ones. */
const isReal = (s: FullScan) => !s.summary.isDemo;

/** Scans saved by earlier versions called the AI source "claude" and did not record the provider. */
function upgrade(scan: FullScan): FullScan {
  const next = upgradeFields(scan);
  if (!next.details.findings.some((f) => f.likelyFalsePositive)) return next;
  const findings = lockFindings(next.details.findings);
  return { summary: { ...next.summary, ...tally(findings, next.details.findingStatus) }, details: { ...next.details, findings } };
}

function upgradeFields(scan: FullScan): FullScan {
  if (scan.summary.aiProvider !== undefined) return scan;
  const findings = scan.details.findings.map((f) => ((f.source as string) === 'claude' ? { ...f, source: 'ai' as const } : f));
  const aiProvider = scan.details.engines.some((e) => e.id === 'claude' && (e.state === 'ok' || e.state === 'partial')) ? 'Anthropic Claude' : null;
  return { summary: { ...scan.summary, aiProvider, aiModel: null }, details: { ...scan.details, findings } };
}

const get = (key: string) => { try { return localStorage.getItem(key); } catch { return null; } };

/**
 * Scans of people who use the app without an account. It starts empty. Large projects exceed the 5 MB of
 * localStorage, so scans live in IndexedDB. Browsers that block it keep using localStorage.
 */
export function createLocalStore(): ScanStore {
  let loading: Promise<FullScan[]> | null = null;
  let scans: FullScan[] = [];
  let database = true;

  const load = async (): Promise<FullScan[]> => {
    let old: FullScan[] = [];
    try {
      const raw = get(KEY);
      if (raw) old = (JSON.parse(raw) as FullScan[]).filter(isReal);
    } catch { /* Corrupt data: start empty. */ }
    try {
      const stored = await localDb.all();
      // Removing a leftover sample may fail without harm: it is filtered out again next time.
      for (const s of stored) if (!isReal(s)) await localDb.remove(s.summary.scanId).catch(() => undefined);
      scans = stored.filter(isReal);
      // Left from an earlier version, or from a time when the database was blocked.
      for (const s of old) if (!scans.some((x) => x.summary.scanId === s.summary.scanId)) { scans.push(s); await localDb.put(s); }
      try {
        localStorage.removeItem(KEY);
        localStorage.removeItem('cs-demo-seeded');
      } catch { /* Read again next time. */ }
    } catch {
      database = false;
      scans = old;
    }
    return (scans = scans.map(upgrade));
  };
  const ready = async () => { await (loading ??= load()); return scans; };
  const keep = async (changed: FullScan | null, removed?: string) => {
    if (database) {
      if (changed) await localDb.put(changed);
      if (removed) await localDb.remove(removed);
      return;
    }
    try {
      localStorage.setItem(KEY, JSON.stringify(scans));
    } catch {
      throw new Error('The browser storage is full or blocked');
    }
  };
  const patch = async (id: string, fn: (s: FullScan) => FullScan) => {
    await ready();
    const at = scans.findIndex((s) => s.summary.scanId === id);
    if (at < 0) return;
    const next = fn(scans[at]!);
    scans = scans.with(at, next);
    await keep(next);
  };

  return {
    list: async () => (await ready()).map((s) => s.summary).sort((a, b) => b.createdAt.localeCompare(a.createdAt)),
    details: async (id) => (await ready()).find((s) => s.summary.scanId === id)?.details ?? null,
    async save(scan) {
      await ready();
      scans = [scan, ...scans.filter((s) => s.summary.scanId !== scan.summary.scanId)];
      await keep(scan);
    },
    setFindingStatus: (id, findingId, status, summary) => patch(id, (s) => ({
      summary: { ...s.summary, ...summary }, details: { ...s.details, findingStatus: { ...s.details.findingStatus, [findingId]: status } },
    })),
    setUatStatus: (id, _cases, caseId, status) => patch(id, (s) => ({
      ...s, details: { ...s.details, uatCases: s.details.uatCases.map((c) => (c.id === caseId ? { ...c, status } : c)) },
    })),
    setUatCases: (id, cases) => patch(id, (s) => ({ summary: { ...s.summary, uatCount: cases.length }, details: { ...s.details, uatCases: cases } })),
    async remove(id) {
      await ready();
      scans = scans.filter((s) => s.summary.scanId !== id);
      await keep(null, id);
    },
  };
}
