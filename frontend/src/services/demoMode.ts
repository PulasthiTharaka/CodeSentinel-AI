import type { FullScan } from '../types';
import type { ScanStore } from './scanStore';

const FLAG = 'cs-demo-data';

/** Whether sample data is loaded in this tab. Only a button turns it on. */
export const demoFlag = {
  get: (): boolean => { try { return sessionStorage.getItem(FLAG) === '1'; } catch { return false; } },
  set: (on: boolean): void => { try { if (on) sessionStorage.setItem(FLAG, '1'); else sessionStorage.removeItem(FLAG); } catch { /* Lost on reload. */ } },
};

/** Sample scans live in memory only, so they never reach the browser database or Firestore. */
export function createDemoStore(samples: FullScan[]): ScanStore {
  let scans = samples;
  const patch = async (id: string, fn: (s: FullScan) => FullScan) => { scans = scans.map((s) => (s.summary.scanId === id ? fn(s) : s)); };
  return {
    list: async () => scans.map((s) => s.summary).sort((a, b) => b.createdAt.localeCompare(a.createdAt)),
    details: async (id) => scans.find((s) => s.summary.scanId === id)?.details ?? null,
    async save(scan) {
      if (!scan.summary.isDemo) throw new Error('A real scan cannot be saved with the sample data');
      scans = [scan, ...scans.filter((s) => s.summary.scanId !== scan.summary.scanId)];
    },
    setFindingStatus: (id, findingId, status, summary) => patch(id, (s) => ({ summary: { ...s.summary, ...summary }, details: { ...s.details, findingStatus: { ...s.details.findingStatus, [findingId]: status } } })),
    setUatStatus: (id, cases) => patch(id, (s) => ({ ...s, details: { ...s.details, uatCases: cases } })),
    setUatCases: (id, cases) => patch(id, (s) => ({ summary: { ...s.summary, uatCount: cases.length }, details: { ...s.details, uatCases: cases } })),
    async remove(id) { scans = scans.filter((s) => s.summary.scanId !== id); },
  };
}
