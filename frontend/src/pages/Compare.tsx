import { AlertTriangle, ArrowRight, CheckCircle2, Minus } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Empty, ModeBadge, Notice, PageHeader, SeverityBadge, Spinner } from '../components/ui';
import { useScans } from '../context/ScanContext';
import { formatDateTime, plural } from '../services/format';
import { compareScans, signed, type DiffItem } from '../services/scanDiff';
import type { FullScan } from '../types';

const SHOWN = 50;

function Group({ title, items, tone, empty, open }: { title: string; items: DiffItem[]; tone: 'bad' | 'good' | 'same'; empty: string; open: boolean }) {
  const [all, setAll] = useState(false);
  const [Icon, cls] = ({ bad: [AlertTriangle, 'text-critical'], good: [CheckCircle2, 'text-good'], same: [Minus, 'text-muted'] } as const)[items.length ? tone : 'same'];
  return (
    <details className={`panel ${tone === 'bad' && items.length ? 'border-critical/60 bg-critical/5' : ''}`} open={open}>
      <summary className="flex cursor-pointer items-center gap-2 p-4 sm:px-5"><Icon className={`h-4 w-4 ${cls}`} aria-hidden /><h2 className="text-base">{title}</h2><span className="tabular-nums text-muted">{items.length}</span></summary>
      {items.length ? <ul className="divide-y divide-line border-t border-line">
        {(all ? items : items.slice(0, SHOWN)).map(({ finding: f, cameBack }, i) => (
          <li key={i} className="flex flex-wrap items-start gap-x-4 gap-y-1 px-4 py-3 sm:px-5"><span className="w-24 shrink-0"><SeverityBadge severity={f.severity} /></span>
            <span className="min-w-0 flex-1 basis-60 [overflow-wrap:anywhere]"><span className="font-medium">{f.title}</span>{cameBack && <span className="ml-2 text-sm font-medium text-critical">Was marked as fixed</span>}<span className="block font-mono text-xs text-muted">{f.file}:{f.line}</span></span></li>
        ))}
        {!all && items.length > SHOWN && <li className="p-4 text-center"><button type="button" className="btn-secondary" onClick={() => setAll(true)}>Show all {items.length}</button></li>}
      </ul> : <p className="border-t border-line p-4 text-sm text-muted sm:px-5">{empty}</p>}
    </details>
  );
}

export default function Compare() {
  const { scans, getScan, loading } = useScans();
  const [params, setParams] = useSearchParams();
  const [pair, setPair] = useState<[FullScan, FullScan] | null>(null);
  const [failed, setFailed] = useState(false);
  // Only projects with two scans have anything to compare.
  const projects = useMemo(() => [...new Set(scans.map((s) => s.projectName))].filter((p) => scans.filter((s) => s.projectName === p).length > 1), [scans]);
  const wanted = scans.find((s) => s.scanId === params.get('head')) ?? scans.find((s) => s.scanId === params.get('base'));
  const project = wanted && projects.includes(wanted.projectName) ? wanted.projectName : projects[0];
  const list = scans.filter((s) => s.projectName === project);
  let head = list.find((s) => s.scanId === params.get('head')) ?? list[0];
  let base = list.find((s) => s.scanId === params.get('base') && s !== head) ?? list[list.indexOf(head!) + 1];
  // The first scan of a project has nothing before it, so it becomes the baseline.
  if (!base && head) { base = head; head = list[0]; }
  const [baseId, headId] = [base?.scanId, head?.scanId];
  useEffect(() => {
    if (loading || !baseId || !headId) return;
    let cancelled = false;
    setPair(null);
    setFailed(false);
    Promise.all([getScan(baseId), getScan(headId)]).then(([a, b]) => { if (!cancelled) { if (a && b) setPair([a, b]); else setFailed(true); } }, () => { if (!cancelled) setFailed(true); });
    return () => { cancelled = true; };
  }, [baseId, headId, loading]); // eslint-disable-line react-hooks/exhaustive-deps -- getScan changes on every edit
  const diff = useMemo(() => (pair ? compareScans(...pair) : null), [pair]);

  if (loading) return <Spinner label="Loading scans" />;
  if (!project || !base || !head) return <Empty title="Nothing to compare yet" action={<Link className="btn-primary" to="/scan">New scan</Link>}>Scan the same project twice, with the same project name, to see what changed.</Empty>;
  const pick = (key: 'base' | 'head', label: string, value: string, other: string) => (
    <div><label className="label" htmlFor={key}>{label}</label>
      <select id={key} className="field" value={value} onChange={(e) => setParams(key === 'base' ? { base: e.target.value, head: other } : { base: other, head: e.target.value }, { replace: true })}>
        {list.map((s) => <option key={s.scanId} value={s.scanId} disabled={s.scanId === other}>{formatDateTime(s.createdAt)}, health {s.healthScore}</option>)}
      </select></div>
  );
  const delta = diff?.score.delta ?? 0;
  return (
    <>
      <PageHeader title="Compare scans">What changed in one project between two scans.</PageHeader>
      <div className="panel mb-4 grid gap-4 p-4 sm:grid-cols-3 sm:p-5">
        <div><label className="label" htmlFor="project">Project</label><select id="project" className="field" value={project} onChange={(e) => setParams({ head: scans.find((s) => s.projectName === e.target.value)!.scanId }, { replace: true })}>{projects.map((p) => <option key={p}>{p}</option>)}</select></div>
        {pick('base', 'Baseline', base.scanId, head.scanId)}{pick('head', 'Compared with', head.scanId, base.scanId)}
      </div>
      {base.createdAt > head.createdAt && <div className="mb-4"><Notice tone="warn">The baseline is newer than the other scan, so new and fixed are the wrong way round. <button type="button" className="font-medium text-accent hover:underline" onClick={() => setParams({ base: head!.scanId, head: base!.scanId }, { replace: true })}>Swap them</button></Notice></div>}
      {failed ? <Notice tone="error">One of the scans could not be loaded. Reload the page.</Notice> : !diff ? <Spinner label="Comparing" /> : (
        <div className="space-y-4">
          <section className="panel flex flex-wrap items-center gap-x-10 gap-y-4 p-5" aria-label="Score">
            <div><p className="text-sm text-muted">Health score</p>
              <p className="flex items-center gap-2 text-2xl font-semibold tabular-nums">{diff.score.before}<ArrowRight className="h-5 w-5 text-muted" aria-label="to" />{diff.score.after} <span className={`text-lg ${delta > 0 ? 'text-good' : delta < 0 ? 'text-critical' : 'text-muted'}`}>({signed(delta)})</span></p></div>
            <dl className="flex flex-wrap gap-x-8 gap-y-3">{([['New', diff.added.length, diff.added.length ? 'text-critical' : ''], ['Fixed', diff.fixed.length, ''], ['Unchanged', diff.unchanged.length, '']] as const).map(([k, n, cls]) => <div key={k}><dt className="text-sm text-muted">{k}</dt><dd className={`text-xl font-semibold tabular-nums ${cls}`}>{n}</dd></div>)}</dl>
            <div className="flex flex-wrap gap-2 text-sm"><ModeBadge scan={base} /><ArrowRight className="h-4 w-4 text-muted" aria-hidden /><ModeBadge scan={head} /></div>
          </section>
          {diff.notes.map((n) => <Notice key={n} tone="warn">{n}</Notice>)}
          <Group title="New issues" tone="bad" items={diff.added} open empty="No new issues. Nothing got worse." />
          <Group title="Fixed issues" tone="good" items={diff.fixed} open empty="No issues were fixed between these scans." />
          <Group title="Unchanged issues" tone="same" items={diff.unchanged} open={false} empty="No issue is in both scans." />
          <p className="text-sm text-muted">{plural(diff.added.length + diff.fixed.length + diff.unchanged.length, 'issue')} compared by file, weakness and title, so moved lines do not count as changes. Ignored findings are left out.</p>
        </div>
      )}
    </>
  );
}
