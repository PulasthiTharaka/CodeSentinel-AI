import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { CategoryBars, RiskTrend, SeverityDonut } from '../components/Charts';
import { Empty, ModeBadge, Notice, PageHeader, SampleTag, Spinner } from '../components/ui';
import { useScans } from '../context/ScanContext';
import { formatDateTime, plural } from '../services/format';
import { scoreLabel, totalFindings } from '../services/scoring';

const TONE = { good: 'bg-good', medium: 'bg-medium', high: 'bg-high', critical: 'bg-critical' } as const;

export function ScoreMeter({ score }: { score: number }) {
  const { label, tone } = scoreLabel(score);
  return (
    <div>
      <p className="flex items-baseline gap-2"><span className="text-4xl font-semibold tabular-nums">{score}</span><span className="text-sm text-muted">/ 100</span></p>
      <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-raised" role="meter" aria-label="Health score" aria-valuenow={score} aria-valuemin={0} aria-valuemax={100}>
        <div className={`h-full rounded-full ${TONE[tone]}`} style={{ width: `${Math.max(score, 2)}%` }} />
      </div>
      <p className="mt-2 text-sm text-muted">{label}</p>
    </div>
  );
}

const Kpi = ({ label, value, note }: { label: string; value: number; note: string }) => (
  <div className="panel p-5">
    <p className="text-sm text-muted">{label}</p>
    <p className="mt-1 text-4xl font-semibold tabular-nums">{value}</p>
    <p className="mt-2 text-sm text-muted">{note}</p>
  </div>
);

export default function Dashboard() {
  const { scans, loading, error, reload, addSample } = useScans();
  const navigate = useNavigate();
  const [selected, setSelected] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [addError, setAddError] = useState(false);

  if (loading) return <Spinner label="Loading scans" />;
  if (error) return <Notice tone="error" action={<button type="button" className="btn-secondary" onClick={reload}>Try again</button>}>{error}</Notice>;
  const sample = async () => {
    setAdding(true);
    setAddError(false);
    try { navigate(`/scans/${await addSample()}`); } catch { setAddError(true); setAdding(false); }
  };
  if (!scans.length) {
    return (
      <div className="space-y-4">
        <Empty title="Scan your first project" action={<><Link to="/scan" className="btn-primary">New scan</Link><button type="button" className="btn-secondary" disabled={adding} onClick={sample}>Add a sample scan</button></>}>
          Upload a ZIP, paste a GitHub link or drop in a snippet. Your scores and trends appear here.
        </Empty>
        {addError && <Notice tone="error">The sample could not be saved. Try again.</Notice>}
      </div>
    );
  }

  const projects = [...new Set(scans.map((s) => s.projectName))];
  const project = selected && projects.includes(selected) ? selected : projects[0]!;
  const history = scans.filter((s) => s.projectName === project);
  const latest = history[0]!;
  // With a single scan there is no trend yet, so show the project that has the most history.
  const longest = projects.map((p) => scans.filter((s) => s.projectName === p)).sort((a, b) => b.length - a.length)[0]!;

  return (
    <>
      <PageHeader title="Overview" actions={<>
        <label className="sr-only" htmlFor="project">Project</label>
        <select id="project" className="field w-auto min-w-44" value={project} onChange={(e) => setSelected(e.target.value)}>{projects.map((p) => <option key={p}>{p}</option>)}</select>
        <Link to="/scan" className="btn-primary">New scan</Link>
      </>}>
        <span className="flex flex-wrap items-center gap-2">Latest scan of {project}, {formatDateTime(latest.createdAt)} <ModeBadge scan={latest} /> {latest.isDemo && <SampleTag />}</span>
      </PageHeader>
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="panel p-5"><p className="mb-1 text-sm text-muted">Health score</p><ScoreMeter score={latest.healthScore} /></div>
        <Kpi label="Critical issues" value={latest.severityCounts.Critical} note={latest.severityCounts.Critical ? 'Fix these before release' : 'None unresolved'} />
        <Kpi label="Total findings" value={totalFindings(latest)} note={`${latest.severityCounts.High} high severity`} />
        <Kpi label="UAT cases" value={latest.uatCount} note="Generated for this scan" />
      </div>
      <section className="panel mt-4 flex flex-wrap items-center justify-between gap-4 p-5">
        <p className="max-w-3xl">{latest.summary}</p>
        <Link to={`/scans/${latest.scanId}`} className="btn-secondary">Review {plural(totalFindings(latest), 'finding')}</Link>
      </section>
      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <SeverityDonut counts={latest.severityCounts} />
        <CategoryBars counts={latest.categoryCounts} />
        <div className="lg:col-span-2"><RiskTrend scans={history.length > 1 ? history : longest} /></div>
      </div>
    </>
  );
}
