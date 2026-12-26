import type { ReactNode } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useScans } from '../context/ScanContext';
import { Empty, Notice } from './ui';

/** Shown wherever a page needs a scan and there is none. Sample data loads only from here or the start page. */
export function NoScans({ title = 'No scans yet', children }: { title?: string; children: ReactNode }) {
  const { loadDemo } = useScans();
  return (
    <Empty title={title} action={<><Link to="/scan" className="btn-primary">New scan</Link><button type="button" className="btn-secondary" onClick={loadDemo}>Load demo data</button></>}>{children}</Empty>
  );
}

export function DemoBanner() {
  const { demo, clearDemo } = useScans();
  const navigate = useNavigate();
  if (!demo) return null;
  // A page about a sample scan has nothing to show afterwards.
  return (
    <Notice action={<button type="button" className="btn-secondary" onClick={() => { clearDemo(); navigate('/'); }}>Clear demo data</button>}>
      You are looking at sample data. Your own scans are kept apart and come back when you clear it.
    </Notice>
  );
}
