import { GitCompareArrows, Trash2 } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { Empty, ModeBadge, Notice, PageHeader, SampleTag, Spinner } from '../components/ui';
import { useScans } from '../context/ScanContext';
import { formatDateTime } from '../services/format';
import { scoreLabel, totalFindings } from '../services/scoring';

const SOURCE = { zip: 'ZIP', folder: 'Folder', local: 'Local path', github: 'GitHub', snippet: 'Snippet' } as const;

export default function History() {
  const { scans, loading, error, reload, remove } = useScans();
  const [confirming, setConfirming] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);
  if (loading) return <Spinner label="Loading scans" />;
  if (error) return <Notice tone="error" action={<button type="button" className="btn-secondary" onClick={reload}>Try again</button>}>{error}</Notice>;
  if (!scans.length) return <Empty title="No scans yet" action={<Link to="/scan" className="btn-primary">New scan</Link>}>Finished scans are listed here.</Empty>;
  const repeated = new Set(scans.map((s) => s.projectName).filter((p, i, all) => all.indexOf(p) !== i));
  return (
    <>
      <PageHeader title="History" actions={<>{repeated.size > 0 && <Link to="/compare" className="btn-secondary"><GitCompareArrows className="h-4 w-4" aria-hidden />Compare scans</Link>}<Link to="/scan" className="btn-primary">New scan</Link></>}>Your {scans.length === 50 ? '50 most recent' : ''} scans, newest first.</PageHeader>
      {failed && <div className="mb-4"><Notice tone="error">The scan could not be deleted. Try again.</Notice></div>}
      <div className="panel relative overflow-x-auto">
        <table className="w-full min-w-[720px]">
          <thead className="border-b border-line"><tr><th className="th">Project</th><th className="th">Scanned</th><th className="th hidden xl:table-cell">Source</th><th className="th">Mode</th><th className="th text-right">Health</th><th className="th text-right">Critical</th><th className="th text-right">Findings</th><th className="th"><span className="sr-only">Actions</span></th></tr></thead>
          <tbody className="divide-y divide-line">
            {scans.map((s) => (
              <tr key={s.scanId} className="hover:bg-raised/40">
                <td className="td"><Link to={`/scans/${s.scanId}`} className="font-medium text-accent hover:underline">{s.projectName}</Link> {s.isDemo && <span className="ml-1.5"><SampleTag /></span>}</td>
                <td className="td whitespace-nowrap">{formatDateTime(s.createdAt)}</td>
                <td className="td hidden xl:table-cell">{SOURCE[s.sourceType]}</td>
                <td className="td"><ModeBadge scan={s} /></td>
                <td className="td whitespace-nowrap text-right tabular-nums">{s.healthScore} <span className="text-muted">{scoreLabel(s.healthScore).label.toLowerCase()}</span></td>
                <td className="td text-right tabular-nums">{s.severityCounts.Critical}</td>
                <td className="td text-right tabular-nums">{totalFindings(s)}</td>
                <td className="td whitespace-nowrap py-1.5 text-right">
                  {confirming === s.scanId ? (
                    <span className="inline-flex gap-1">
                      <button type="button" className="btn-ghost text-critical" onClick={() => { setConfirming(null); setFailed(false); remove(s.scanId).catch(() => setFailed(true)); }}>Delete scan</button>
                      <button type="button" className="btn-ghost" onClick={() => setConfirming(null)}>Keep</button>
                    </span>
                  ) : <>{repeated.has(s.projectName) && <Link className="btn-ghost" aria-label={`Compare scan of ${s.projectName}`} title="Compare with the scan before it" to={`/compare?head=${s.scanId}`}><GitCompareArrows className="h-4 w-4" aria-hidden /></Link>}<button type="button" className="btn-ghost" aria-label={`Delete scan of ${s.projectName}`} onClick={() => setConfirming(s.scanId)}><Trash2 className="h-4 w-4" /></button></>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
