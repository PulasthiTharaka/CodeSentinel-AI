import { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useScans } from '../context/ScanContext';
import { formatDateTime } from '../services/format';
import type { FullScan } from '../types';

/** The scan chosen through ?scan=, falling back to the newest one. */
export function useSelectedScan() {
  const { scans, getScan, loading: listLoading } = useScans();
  const [params, setParams] = useSearchParams();
  const wanted = params.get('scan');
  const id = scans.some((s) => s.scanId === wanted) ? wanted! : scans[0]?.scanId ?? null;
  const [scan, setScan] = useState<FullScan | null>(null);
  const [error, setError] = useState(false);
  useEffect(() => {
    let cancelled = false;
    setScan(null);
    setError(false);
    if (id) getScan(id).then((s) => { if (!cancelled) { setScan(s); setError(!s); } }, () => { if (!cancelled) setError(true); });
    return () => { cancelled = true; };
  }, [id]); // eslint-disable-line react-hooks/exhaustive-deps -- getScan changes on every edit; reload only for a new id
  const select = useCallback((next: string) => setParams({ scan: next }, { replace: true }), [setParams]);
  return { id, scan, setScan, select, error, loading: listLoading || (id !== null && !scan && !error) };
}

export function ScanPicker({ id, onSelect }: { id: string | null; onSelect: (id: string) => void }) {
  const { scans } = useScans();
  return (
    <div>
      <label className="label" htmlFor="scan-picker">Scan</label>
      <select id="scan-picker" className="field" value={id ?? ''} onChange={(e) => onSelect(e.target.value)}>
        {scans.map((s) => <option key={s.scanId} value={s.scanId}>{s.projectName}, {formatDateTime(s.createdAt)}</option>)}
      </select>
    </div>
  );
}
