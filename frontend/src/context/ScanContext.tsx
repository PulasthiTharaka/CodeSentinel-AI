import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { demoScans } from '../data/demoData';
import { api, ApiError, type LiveResult, type ScanStatus } from '../services/api';
import { createDemoStore, demoFlag } from '../services/demoMode';
import { mergeLive } from '../services/live';
import { createLocalStore, type ScanStore } from '../services/scanStore';
import { tally, toFullScan } from '../services/scoring';
import type { FullScan, Health, IssueStatus, ScanSummary, UatCase, UatStatus } from '../types';
import { useAuth } from './AuthContext';

interface ActiveScan { scanId: string; status: ScanStatus | null }
interface ScanValue {
  scans: ScanSummary[];
  loading: boolean;
  error: string | null;
  reload: () => void;
  health: Health | null;
  healthChecked: boolean;
  active: ActiveScan | null;
  /** Problem with the last live scan, including a result that could not be saved. */
  scanError: string | null;
  retrySave: (() => void) | null;
  track: (scanId: string) => void;
  cancel: () => Promise<void>;
  clearScanError: () => void;
  getScan: (scanId: string) => Promise<FullScan | null>;
  /** Sample data is loaded. `scans` then holds only samples, otherwise only real scans. */
  demo: boolean;
  loadDemo: () => void;
  clearDemo: () => void;
  setFindingStatus: (scan: FullScan, findingId: string, status: IssueStatus) => Promise<FullScan>;
  setUatStatus: (scan: FullScan, caseId: string, status: UatStatus) => Promise<FullScan>;
  setUatCases: (scan: FullScan, cases: UatCase[]) => Promise<FullScan>;
  /** Add the results of a live check, in place of an earlier one. */
  saveLive: (scan: FullScan, result: LiveResult) => Promise<FullScan>;
  remove: (scanId: string) => Promise<void>;
}
const Ctx = createContext<ScanValue | null>(null);

const activeKey = (uid: string) => `cs-active-scan-${uid}`;
const remember = (uid: string, id: string | null) => {
  try {
    if (id) localStorage.setItem(activeKey(uid), id);
    else localStorage.removeItem(activeKey(uid));
  } catch { /* The scan just will not resume after a reload. */ }
};
const recall = (uid: string) => { try { return localStorage.getItem(activeKey(uid)); } catch { return null; } };

export function ScanProvider({ children }: { children: ReactNode }) {
  const { user } = useAuth();
  const uid = user?.uid ?? '';
  /** The real scans, and the samples while they are loaded. Pages only ever see one of the two. */
  const [own, setOwn] = useState<ScanStore | null>(null);
  const [samples, setSamples] = useState<ScanStore | null>(null);
  const store = samples ?? own;
  const shown = useRef(store);
  shown.current = store;
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [health, setHealth] = useState<Health | null>(null);
  const [healthChecked, setHealthChecked] = useState(false);
  const [active, setActive] = useState<ActiveScan | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [unsaved, setUnsaved] = useState<FullScan | null>(null);
  /** Finished scans kept in memory, so results stay viewable even if saving failed. */
  const memory = useRef(new Map<string, FullScan>());

  useEffect(() => {
    let cancelled = false;
    setOwn(null);
    setSamples(user && demoFlag.get() ? createDemoStore(demoScans()) : null);
    setScans([]);
    memory.current.clear();
    if (!user) return;
    setLoading(true);
    setError(null);
    if (user.isLocal) setOwn(createLocalStore());
    else {
      import('../services/firestoreStore').then(
        (m) => { if (!cancelled) setOwn(m.createFirestoreStore(user.uid)); },
        () => { if (!cancelled) { setError('Your scans could not be loaded. Reload the page.'); setLoading(false); } },
      );
    }
    setActive((() => { const id = recall(user.uid); return id ? { scanId: id, status: null } : null; })());
    return () => { cancelled = true; };
  }, [uid]); // eslint-disable-line react-hooks/exhaustive-deps -- `user` changes only with uid

  const refresh = useCallback(async (s: ScanStore) => {
    try {
      const list = await s.list();
      // The view changed meanwhile, and its own list is on the way.
      if (shown.current !== s) return;
      setScans(list);
      setError(null);
    } catch (err) {
      if (shown.current !== s) return;
      console.error(err);
      setError('Your scans could not be loaded. Check your connection and the Firestore setup, then try again.');
      setLoading(false);
      return;
    }
    setLoading(false);
  }, []);
  useEffect(() => { if (store) void refresh(store); }, [store, refresh]);

  useEffect(() => {
    const abort = new AbortController();
    const check = () => api.health(abort.signal).then(setHealth, () => { if (!abort.signal.aborted) setHealth(null); }).finally(() => setHealthChecked(true));
    void check();
    const timer = setInterval(check, 60_000);
    return () => { abort.abort(); clearInterval(timer); };
  }, []);

  const showDemo = useCallback((on: boolean) => {
    demoFlag.set(on);
    for (const [id, s] of memory.current) if (s.summary.isDemo) memory.current.delete(id);
    setScans([]);
    setError(null);
    setLoading(true);
    setSamples(on ? createDemoStore(demoScans()) : null);
  }, []);
  const loadDemo = useCallback(() => showDemo(true), [showDemo]);
  const clearDemo = useCallback(() => showDemo(false), [showDemo]);

  const persist = useCallback(async (scan: FullScan) => {
    if (!own) return;
    // A real result ends the demo, so that the two never appear together.
    if (demoFlag.get()) clearDemo();
    try {
      await own.save(scan);
      setUnsaved(null);
      setScanError(null);
      await refresh(own);
    } catch (err) {
      console.error(err);
      setUnsaved(scan);
      setScanError('The scan finished, but it could not be saved. Keep this tab open and try saving again.');
    }
  }, [own, refresh, clearDemo]);

  // Follow a running scan from any page, and resume after a reload.
  const activeId = active?.scanId;
  useEffect(() => {
    if (!activeId || !own) return;
    let timer = 0;
    let stopped = false;
    let failures = 0;
    const finish = (message: string | null) => {
      remember(uid, null);
      setActive(null);
      setScanError(message);
    };
    const poll = async () => {
      try {
        const status = await api.scanStatus(activeId);
        if (stopped) return;
        failures = 0;
        if (status.state === 'done' && status.result) {
          const scan = toFullScan(status.result);
          memory.current.set(scan.summary.scanId, scan);
          // Show the result first: a save can stall while the browser is offline.
          setActive({ scanId: activeId, status });
          await persist(scan);
          remember(uid, null);
          return;
        }
        if (status.state === 'failed') return finish(status.error);
        if (status.state === 'cancelled') return finish(null);
        setActive({ scanId: activeId, status });
      } catch (err) {
        if (stopped) return;
        if (err instanceof ApiError && err.status === 404) return finish('The scan is no longer on the server. It may have restarted. Run the scan again.');
        if (++failures >= 15) return finish('Lost contact with the scanning server.');
      }
      timer = window.setTimeout(poll, 1500);
    };
    void poll();
    return () => { stopped = true; clearTimeout(timer); };
  }, [activeId, own, uid, persist]);

  const track = useCallback((scanId: string) => {
    remember(uid, scanId);
    setScanError(null);
    setActive({ scanId, status: null });
  }, [uid]);

  const cancel = useCallback(async () => {
    if (!activeId) return;
    await api.cancelScan(activeId).catch(() => undefined);
    remember(uid, null);
    setActive(null);
  }, [activeId, uid]);

  const getScan = useCallback(async (scanId: string): Promise<FullScan | null> => {
    const cached = memory.current.get(scanId);
    if (cached) return cached;
    const summary = scans.find((s) => s.scanId === scanId);
    if (!store || !summary) return null;
    const details = await store.details(scanId);
    if (!details) return null;
    // Counted again, because older scans let the AI drop serious results from the score.
    const scan = { summary: details.omittedFindings || details.shortened ? summary : { ...summary, ...tally(details.findings, details.findingStatus) }, details };
    memory.current.set(scanId, scan);
    return scan;
  }, [scans, store]);

  /**
   * Apply an edit to the newest copy at once, then save it. Quick successive edits build on
   * each other, and a failed save undoes only its own change.
   */
  const edit = useCallback(async (scan: FullScan, apply: (s: FullScan) => FullScan, undo: (s: FullScan) => FullScan, save: (next: FullScan) => Promise<void>) => {
    const id = scan.summary.scanId;
    const put = (next: FullScan) => {
      memory.current.set(id, next);
      setScans((list) => list.map((x) => (x.scanId === id ? next.summary : x)));
    };
    const latest = () => memory.current.get(id) ?? scan;
    const next = apply(latest());
    put(next);
    try {
      await save(next);
    } catch (err) {
      put(undo(latest()));
      throw err;
    }
    return latest();
  }, []);

  const setFindingStatus = useCallback((scan: FullScan, findingId: string, status: IssueStatus) => {
    const previous = (memory.current.get(scan.summary.scanId) ?? scan).details.findingStatus[findingId];
    const apply = (to: IssueStatus | undefined) => (s: FullScan): FullScan => {
      const { [findingId]: _old, ...rest } = s.details.findingStatus;
      const findingStatus = to ? { ...rest, [findingId]: to } : rest;
      return { summary: { ...s.summary, ...tally(s.details.findings, findingStatus) }, details: { ...s.details, findingStatus } };
    };
    return edit(scan, apply(status), apply(previous), ({ summary: { scanId, healthScore, severityCounts, categoryCounts } }) =>
      store!.setFindingStatus(scanId, findingId, status, { healthScore, severityCounts, categoryCounts }));
  }, [store, edit]);

  const setUatStatus = useCallback((scan: FullScan, caseId: string, status: UatStatus) => {
    const previous = scan.details.uatCases.find((c) => c.id === caseId)?.status ?? 'Pending';
    const apply = (to: UatStatus) => (s: FullScan): FullScan => ({ ...s, details: { ...s.details, uatCases: s.details.uatCases.map((c) => (c.id === caseId ? { ...c, status: to } : c)) } });
    return edit(scan, apply(status), apply(previous), (next) => store!.setUatStatus(next.summary.scanId, next.details.uatCases, caseId, status));
  }, [store, edit]);

  const setUatCases = useCallback((scan: FullScan, cases: UatCase[]) => {
    const apply = (to: UatCase[]) => (s: FullScan): FullScan => ({ summary: { ...s.summary, uatCount: to.length }, details: { ...s.details, uatCases: to } });
    return edit(scan, apply(cases), apply(scan.details.uatCases), () => store!.setUatCases(scan.summary.scanId, cases));
  }, [store, edit]);

  const saveLive = useCallback(async (scan: FullScan, result: LiveResult) => {
    const next = mergeLive(memory.current.get(scan.summary.scanId) ?? scan, result);
    await store!.save(next);
    memory.current.set(next.summary.scanId, next);
    setScans((list) => list.map((x) => (x.scanId === next.summary.scanId ? next.summary : x)));
    return next;
  }, [store]);

  const remove = useCallback(async (scanId: string) => {
    await store!.remove(scanId);
    memory.current.delete(scanId);
    setScans((list) => list.filter((s) => s.scanId !== scanId));
  }, [store]);

  const reload = useCallback(() => { if (store) { setLoading(true); void refresh(store); } }, [store, refresh]);
  const clearScanError = useCallback(() => setScanError(null), []);

  const value = useMemo<ScanValue>(() => ({
    scans, loading, error, reload, health, healthChecked, active, scanError, retrySave: unsaved ? () => void persist(unsaved) : null,
    track, cancel, clearScanError, getScan, demo: samples !== null, loadDemo, clearDemo, setFindingStatus, setUatStatus, setUatCases, saveLive, remove,
  }), [scans, loading, error, reload, health, healthChecked, active, scanError, unsaved, persist, track, cancel, clearScanError, getScan, samples, loadDemo, clearDemo, setFindingStatus, setUatStatus, setUatCases, saveLive, remove]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useScans() {
  const value = useContext(Ctx);
  if (!value) throw new Error('useScans needs ScanProvider');
  return value;
}
