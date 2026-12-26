import { demoDb } from './codeCache';
import { lockFindings, tally } from './scoring';
import type { FullScan, IssueStatus, ScanDetails, ScanSummary, UatCase, UatStatus } from '../types';

export type SummaryPatch = Pick<ScanSummary, 'severityCounts' | 'categoryCounts' | 'healthScore'>;

/** Where scans live: Firestore when signed in, this browser in demo mode. */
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
const SEEDED = 'cs-demo-seeded';

/** Scans saved by earlier versions called the AI source "claude" and did not record the provider. */
function upgrade(scan: FullScan, samples: FullScan[]): FullScan {
  const next = upgradeFields(scan, samples);
  if (!next.details.findings.some((f) => f.likelyFalsePositive)) return next;
  const findings = lockFindings(next.details.findings);
  return { summary: { ...next.summary, ...tally(findings, next.details.findingStatus) }, details: { ...next.details, findings } };
}

function upgradeFields(scan: FullScan, samples: FullScan[]): FullScan {
  // Samples saved before newer checks existed take them from the current samples.
  const sample = scan.summary.isDemo && !scan.details.project?.supplyChain ? samples.find((x) => x.summary.scanId === scan.summary.scanId) ?? samples[0] : undefined;
  if (sample) scan = { ...scan, details: { ...scan.details, accessibility: sample.details.accessibility, hygiene: sample.details.hygiene, endpoints: sample.details.endpoints, project: sample.details.project, patch: sample.details.patch,
    findings: scan.details.findings.map((f) => ({ ...f, module: sample.details.findings.find((x) => x.file === f.file)?.module })) } };
  if (scan.summary.aiProvider !== undefined) return scan;
  const findings = scan.details.findings.map((f) => ((f.source as string) === 'claude' ? { ...f, source: 'ai' as const } : f));
  const aiProvider = scan.details.engines.some((e) => e.id === 'claude' && (e.state === 'ok' || e.state === 'partial')) ? 'Anthropic Claude' : null;
  return { summary: { ...scan.summary, aiProvider, aiModel: null }, details: { ...scan.details, findings } };
}

const get = (key: string) => { try { return localStorage.getItem(key); } catch { return null; } };

/**
 * Demo store, seeded with sample scans on first use. Scans of large projects exceed the 5 MB of localStorage,
 * so they live in IndexedDB. Browsers that block it keep using localStorage.
 */
export function createLocalStore(seed: () => FullScan[]): ScanStore {
  let loading: Promise<FullScan[]> | null = null;
  let scans: FullScan[] = [];
  let database = true;

  const load = async (): Promise<FullScan[]> => {
    let old: FullScan[] | null = null;
    try {
      const raw = get(KEY);
      if (raw) old = JSON.parse(raw) as FullScan[];
    } catch { /* Corrupt data: start from the samples. */ }
    try {
      const stored = await demoDb.all();
      if (stored.length || get(SEEDED)) {
        scans = stored;
        // Left from an earlier version, or from a time when the database was blocked.
        for (const s of old ?? []) if (!stored.some((x) => x.summary.scanId === s.summary.scanId)) { scans.push(s); await demoDb.put(s); }
      } else {
        scans = old ?? seed();
        for (const s of scans) await demoDb.put(s);
      }
      try {
        localStorage.setItem(SEEDED, '1');
        localStorage.removeItem(KEY);
      } catch { /* The samples come back if every scan is deleted. */ }
    } catch {
      database = false;
      scans = old ?? seed();
    }
    return (scans = scans.map((s) => upgrade(s, seed())));
  };
  const ready = async () => { await (loading ??= load()); return scans; };
  const keep = async (changed: FullScan | null, removed?: string) => {
    if (database) {
      if (changed) await demoDb.put(changed);
      if (removed) await demoDb.remove(removed);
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
