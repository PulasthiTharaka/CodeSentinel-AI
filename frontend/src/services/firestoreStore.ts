import { collection, doc, getDoc, getDocs, limit, orderBy, query, updateDoc, where, writeBatch } from 'firebase/firestore';
import type { CodeFix, FullScan, ScanDetails, ScanSummary } from '../types';
import { deleteFixes, deleteFull, keepStorage, loadFixes, loadFull, saveFixes, saveFull } from './codeCache';
import { db } from './firebase';
import { lockFindings } from './scoring';
import type { ScanStore } from './scanStore';

/** Firestore documents are capped at 1 MiB; leave room for status updates. */
const MAX_BYTES = 800_000;
const sizeOf = (v: unknown) => new Blob([JSON.stringify(v)]).size;

/** Remove code excerpts, then drop the least important findings if the document is still too big. */
export function prepareDetails(details: ScanDetails): { doc: ScanDetails; fixes: Record<string, CodeFix> } {
  const fixes: Record<string, CodeFix> = {};
  // Findings arrive sorted by severity, so trimming from the end keeps what matters.
  const findings = details.findings.map((f) => {
    if (f.fix) fixes[f.id] = f.fix;
    return { ...f, fix: null };
  });
  const total = findings.length;
  // The patch holds source code too, so it stays in this browser.
  const { patch: _patch, shortened: _shortened, ...slim } = details;
  let next: ScanDetails = { ...slim, findings };
  const fits = () => sizeOf(next) <= MAX_BYTES;
  // Lists that only add detail give way first, then the least important findings, then long tails.
  if (!fits()) {
    const shorten = <T extends { issues: unknown[] }>(r: T): T => ({ ...r, issues: r.issues.slice(0, 60) });
    next = {
      ...next, ...(next.accessibility && { accessibility: shorten(next.accessibility) }), ...(next.hygiene && { hygiene: shorten(next.hygiene) }),
      ...(next.project && { project: { ...next.project, links: { ...next.project.links, items: next.project.links.items.slice(0, 60) } } }),
      engines: [...next.engines, { id: 'storage', label: 'Cloud storage', state: 'partial', message: 'This project is too large for one cloud record, so the cloud copy is shortened. The full result is kept only in the browser that ran the scan.' }],
    };
  }
  while (findings.length > 100 && !fits()) {
    findings.length = Math.max(100, Math.floor(findings.length * 0.85));
    next = { ...next, findings, omittedFindings: total - findings.length };
  }
  for (let size = 1000; size > 50 && !fits(); size = Math.floor(size / 2)) next = { ...next, endpoints: next.endpoints.slice(0, size), forms: next.forms.slice(0, size), uatCases: next.uatCases.slice(0, size) };
  while (findings.length && !fits()) {
    findings.length = Math.floor(findings.length * 0.85);
    next = { ...next, findings, omittedFindings: total - findings.length };
  }
  return { doc: next, fixes };
}

/**
 * One small and one large document per scan. Lists read only the small one, and each
 * status change is a field update, which keeps usage within the Spark free tier.
 */
export function createFirestoreStore(uid: string): ScanStore {
  const summaryRef = (id: string) => doc(db, 'scans', id);
  const detailsRef = (id: string) => doc(db, 'scanDetails', id);
  return {
    async list() {
      const snap = await getDocs(query(collection(db, 'scans'), where('userId', '==', uid), orderBy('createdAt', 'desc'), limit(50)));
      return snap.docs.map((d) => {
        const { userId: _userId, ...summary } = d.data();
        // Scans saved before AI providers were recorded have no such fields.
        return { aiProvider: null, aiModel: null, ...summary } as ScanSummary;
        // Earlier versions could save a sample scan to the account.
      }).filter((s) => !s.isDemo);
    },
    async details(id) {
      const [snap, fixes, full] = await Promise.all([getDoc(detailsRef(id)), loadFixes(uid, id), loadFull(uid, id)]);
      if (!snap.exists()) return null;
      const { userId: _userId, ...rest } = snap.data();
      const details = rest as ScanDetails;
      const short = details.engines.some((e) => e.id === 'storage');
      // The complete copy of this browser wins, unless a newer live check was saved from another one.
      if (full && full.live?.checkedAt === details.live?.checkedAt) {
        const status = new Map(details.uatCases.map((c) => [c.id, c.status]));
        return { ...full, findings: lockFindings(full.findings), findingStatus: details.findingStatus, uatCases: short ? full.uatCases.map((c) => ({ ...c, status: status.get(c.id) ?? c.status })) : details.uatCases };
      }
      return { ...details, ...(short && { shortened: true }), findings: lockFindings(details.findings.map((f) => ({ ...f, fix: fixes[f.id] ?? null }))) };
    },
    async save({ summary, details }: FullScan) {
      const prepared = prepareDetails(details);
      keepStorage();
      await Promise.all([saveFixes(uid, summary.scanId, prepared.fixes), details.shortened ? undefined : saveFull(uid, summary.scanId, details)]);
      const batch = writeBatch(db);
      batch.set(summaryRef(summary.scanId), { ...summary, userId: uid });
      batch.set(detailsRef(summary.scanId), { ...prepared.doc, userId: uid });
      await batch.commit();
    },
    async setFindingStatus(id, findingId, status, summary) {
      const batch = writeBatch(db);
      batch.update(detailsRef(id), { [`findingStatus.${findingId}`]: status });
      batch.update(summaryRef(id), { ...summary });
      await batch.commit();
    },
    async setUatStatus(id, cases, caseId, status) {
      const uatCases = cases.map((c) => (c.id === caseId ? { ...c, status } : c));
      await updateDoc(detailsRef(id), { uatCases });
      const full = await loadFull(uid, id);
      if (full) await saveFull(uid, id, { ...full, uatCases });
    },
    async setUatCases(id, cases) {
      const batch = writeBatch(db);
      batch.update(detailsRef(id), { uatCases: cases });
      batch.update(summaryRef(id), { uatCount: cases.length });
      await batch.commit();
      const full = await loadFull(uid, id);
      if (full) await saveFull(uid, id, { ...full, uatCases: cases });
    },
    async remove(id) {
      const batch = writeBatch(db);
      batch.delete(summaryRef(id));
      batch.delete(detailsRef(id));
      await batch.commit();
      await Promise.all([deleteFixes(uid, id), deleteFull(uid, id)]);
    },
  };
}
