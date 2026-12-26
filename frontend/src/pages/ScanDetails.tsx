import { ChevronDown, GitCompareArrows, Scale, Search, X } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { Link, useParams, useSearchParams } from 'react-router-dom';
import { ArchitecturePanel } from '../components/ArchitecturePanel';
import { DiffViewer } from '../components/DiffViewer';
import { ExportButtons } from '../components/ExportButtons';
import { OwaspPanel } from '../components/OwaspPanel';
import { ProjectPanel } from '../components/ProjectPanel';
import { AccessibilityPanel, HygienePanel } from '../components/QualityPanels';
import { ScoreCards } from '../components/ScoreCards';
import { Tabs } from '../components/Tabs';
import { TestPackPanel } from '../components/TestPackPanel';
import { Empty, EngineList, ModeBadge, Notice, PageHeader, SampleTag, SeverityBadge, Spinner } from '../components/ui';
import { useAuth } from '../context/AuthContext';
import { useScans } from '../context/ScanContext';
import { formatDateTime, plural } from '../services/format';
import { sourceLabel } from '../services/scanMode';
import { inArea, type AreaKind } from '../services/projectStats';
import { scorecard } from '../services/scorecard';
import { awaitsDecision, DISPUTE, statusOf, totalFindings } from '../services/scoring';
import { CATEGORIES, ISSUE_STATUSES, SEVERITIES, type Finding, type FullScan, type IssueStatus } from '../types';
import { ScoreMeter } from './Dashboard';

const TABS = ['findings', 'project', 'architecture', 'owasp', 'accessibility', 'hygiene', 'tests'] as const;
type TabId = (typeof TABS)[number];

/** Rows shown at first. Large projects can have thousands of findings. */
const PAGE = 100;

function FindingRow({ finding: f, status, onStatus, open, onToggle, diffsStayLocal, provider, undecided }: {
  finding: Finding; status: IssueStatus; onStatus: (s: IssueStatus) => void; open: boolean; onToggle: () => void; diffsStayLocal: boolean; provider: string | null; /** Disputed by the AI and not yet decided by a person. */ undecided: boolean;
}) {
  return (
    <li id={f.id} className="scroll-mt-20">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3 sm:flex-nowrap sm:px-5">
        <button type="button" className="flex min-w-0 flex-1 basis-full items-start gap-3 text-left sm:basis-auto" aria-expanded={open} onClick={onToggle}>
          <ChevronDown className={`mt-1 h-4 w-4 shrink-0 text-muted transition-transform ${open ? '' : '-rotate-90'}`} aria-hidden />
          <span className="min-w-0">
            <span className={`block font-medium [overflow-wrap:anywhere] ${status === 'Fixed' || status === 'Ignored' ? 'text-muted' : ''}`}>{f.title}</span>
            <span className="block font-mono text-xs text-muted [overflow-wrap:anywhere]">{f.file}:{f.line}</span>
            {undecided && <span className="mt-1 inline-flex items-center gap-1 rounded border border-medium/60 bg-medium/10 px-1.5 py-0.5 text-xs font-medium"><Scale className="h-3 w-3 text-medium" aria-hidden />{DISPUTE}</span>}
          </span>
        </button>
        <span className="w-24 shrink-0 max-sm:ml-7"><SeverityBadge severity={f.severity} /></span>
        <select aria-label={`Status of ${f.title}`} className="field w-32 shrink-0 max-sm:ml-auto" value={status} onChange={(e) => onStatus(e.target.value as IssueStatus)}>{ISSUE_STATUSES.map((s) => <option key={s}>{s}</option>)}</select>
      </div>
      {open && (
        <div className="space-y-4 px-4 pb-6 sm:pl-12 sm:pr-5">
          {f.aiDisputed && <Notice tone={undecided ? 'warn' : 'info'} action={undecided && <span className="flex flex-wrap gap-2"><button type="button" className="btn-secondary" onClick={() => onStatus('Open')}>Keep as an issue</button><button type="button" className="btn-secondary" onClick={() => onStatus('Ignored')}>Agree and ignore</button></span>}>
            <span className="font-medium">{DISPUTE}. </span>{provider ?? 'The AI'} thinks this is a false positive: {f.reviewNote ?? 'no reason given.'} {undecided ? 'It is too serious to dismiss without you, so it still counts in the score. Look at the code, then decide.' : `You decided: ${status}.`}</Notice>}
          {f.likelyFalsePositive && <Notice>{provider ?? 'The AI'} judged this a likely false positive, so it starts as Ignored. {f.reviewNote}</Notice>}
          <div className="max-w-3xl space-y-3 [overflow-wrap:anywhere]">
            <p>{f.explanation}</p>
            <p><span className="font-medium">How to fix: </span>{f.recommendation}</p>
          </div>
          <dl className="flex flex-wrap gap-x-8 gap-y-2 text-sm">
            {([['Module', f.module ?? 'Not recorded'], ['Category', f.category], ['Confidence', `${f.confidence}%`], ['Found by', sourceLabel(f.source, provider)]] as const).map(([k, val]) => <div key={k}><dt className="text-muted">{k}</dt><dd className="font-medium">{val}</dd></div>)}
            {f.cwe && <div><dt className="text-muted">Weakness</dt><dd><a className="font-medium text-accent hover:underline" target="_blank" rel="noreferrer" href={`https://cwe.mitre.org/data/definitions/${f.cwe.replace(/\D/g, '')}.html`}>{f.cwe}</a></dd></div>}
          </dl>
          {!f.fix && f.exampleFix && (
            <div><p className="mb-1.5 text-sm font-medium">Example of a safe version</p>
              <pre tabIndex={0} aria-label="Example fix" className="overflow-x-auto rounded-lg border border-line bg-canvas p-3 font-mono text-[12.5px] leading-5">{f.exampleFix}</pre></div>
          )}
          {f.fix ? <DiffViewer fix={f.fix} /> : f.source === 'ai' && diffsStayLocal && <p className="text-sm text-muted">Code comparisons are kept only in the browser that ran the scan, because source code is never stored in the cloud.</p>}
        </div>
      )}
    </li>
  );
}

export default function ScanDetails() {
  const { id = '' } = useParams();
  const { user } = useAuth();
  const { scans, getScan, setFindingStatus, loading } = useScans();
  const [scan, setScan] = useState<FullScan | null>(null);
  const [state, setState] = useState<'loading' | 'ready' | 'missing' | 'error'>('loading');
  const [saveError, setSaveError] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState('');
  const [category, setCategory] = useState('');
  const [status, setStatus] = useState('');
  const [area, setArea] = useState<{ kind: AreaKind; name: string } | null>(null);
  const [limit, setLimit] = useState(PAGE);
  /** A finding opened from another tab, which is shown even when it is far down the list. */
  const [pinned, setPinned] = useState<string | null>(null);
  const [params, setParams] = useSearchParams();
  const tab = TABS.find((t) => t === params.get('tab')) ?? 'findings';
  const setTab = (next: TabId) => setParams(next === 'findings' ? {} : { tab: next }, { replace: true });
  const [jumpTo, setJumpTo] = useState<string | null>(null);

  useEffect(() => {
    if (loading) return;
    let cancelled = false;
    setState('loading');
    getScan(id).then((s) => { if (!cancelled) { setScan(s); setState(s ? 'ready' : 'missing'); } }, () => { if (!cancelled) setState('error'); });
    return () => { cancelled = true; };
  }, [id, loading]); // eslint-disable-line react-hooks/exhaustive-deps -- getScan changes on every edit

  useEffect(() => {
    if (!jumpTo || tab !== 'findings') return;
    const row = document.getElementById(jumpTo);
    row?.scrollIntoView({ block: 'center' });
    row?.querySelector('button')?.focus({ preventScroll: true });
    setJumpTo(null);
  }, [jumpTo, tab]);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    const matches = scan && area ? inArea(scan.details, area.kind, area.name) : () => true;
    return scan?.details.findings.filter((f) => matches(f) && (!severity || f.severity === severity) && (!category || f.category === category)
      && (!status || (status === DISPUTE ? awaitsDecision(f, scan.details.findingStatus) : statusOf(f, scan.details.findingStatus) === status))
      && (!q || `${f.title} ${f.file} ${f.explanation} ${f.cwe ?? ''}`.toLowerCase().includes(q))) ?? [];
  }, [scan, query, severity, category, status, area]);
  useEffect(() => setLimit(PAGE), [query, severity, category, status, area]);

  if (state === 'loading' || loading) return <Spinner label="Loading scan" />;
  if (state === 'error') return <Notice tone="error">The scan could not be loaded. Check your connection and reload the page.</Notice>;
  if (!scan) return <Empty title="Scan not found" action={<Link className="btn-primary" to="/history">Go to history</Link>}>It may have been deleted, or it belongs to another account.</Empty>;

  const { summary: s, details: d } = scan;
  const change = async (findingId: string, next: IssueStatus) => {
    setSaveError(false);
    try { setScan(await setFindingStatus(scan, findingId, next)); } catch { setSaveError(true); }
  };
  const filtered = Boolean(query || severity || category || status || area);
  const clear = () => { setQuery(''); setSeverity(''); setCategory(''); setStatus(''); setArea(null); };
  const openFinding = (findingId: string) => { clear(); setPinned(findingId); setOpen(findingId); setTab('findings'); setJumpTo(findingId); };
  const disputes = d.findings.filter((f) => awaitsDecision(f, d.findingStatus)).length;
  const older = scans.some((x) => x.projectName === s.projectName && x.scanId !== s.scanId);
  const shown = Math.max(limit, visible.findIndex((f) => f.id === pinned) + 1);
  const filters = [['Severity', severity, setSeverity, SEVERITIES], ['Category', category, setCategory, CATEGORIES], ['Status', status, setStatus, disputes || status === DISPUTE ? [...ISSUE_STATUSES, DISPUTE] : ISSUE_STATUSES]] as const;

  return (
    <>
      <PageHeader title={s.projectName} actions={<ExportButtons load={async () => scan} />}>
        <span className="flex flex-wrap items-center gap-x-2 gap-y-1">{formatDateTime(s.createdAt)} · {plural(d.fileStats.scanned, 'file')} · {plural(d.fileStats.totalLines, 'line')} <ModeBadge scan={s} /> {s.isDemo && <SampleTag />}</span>
      </PageHeader>
      <div className="mb-4 grid items-start gap-4 lg:grid-cols-[1fr_340px]">
        <div className="min-w-0 space-y-4">
        <section className="panel p-5 sm:p-6">
          <h2 className="text-base">Summary</h2>
          <p className="mt-2 max-w-3xl">{s.summary}</p>
          <div className="mt-5 max-w-sm"><p className="text-sm text-muted">Health score</p><ScoreMeter score={s.healthScore} /></div>
          <div className="mt-6 flex flex-wrap gap-2">
            <Link className="btn-secondary" to={`/uat?scan=${s.scanId}`}>{plural(d.uatCases.length, 'UAT case')}</Link>
            <Link className="btn-secondary" to={`/load?scan=${s.scanId}`}>Load test {plural(d.endpoints.filter((e) => e.method !== 'PAGE').length, 'endpoint')}</Link>
            {older && <Link className="btn-secondary" to={`/compare?head=${s.scanId}`}><GitCompareArrows className="h-4 w-4" aria-hidden />Compare scans</Link>}
          </div>
        </section>
        <ScoreCards scores={scorecard(scan)} />
        </div>
        <section className="panel p-5"><h2 className="mb-3 text-base">What ran</h2><EngineList engines={d.engines} /></section>
      </div>
      {(d.shortened || d.omittedFindings > 0) && <div className="mb-4"><Notice tone="warn">This is the shortened cloud copy of a large scan{d.omittedFindings > 0 && `, without ${plural(d.omittedFindings, 'low-priority finding')}`}. Excel, PDF and the other downloads are incomplete here. Open the scan in the browser that ran it, or scan again.</Notice></div>}
      {disputes > 0 && <div className="mb-4"><Notice tone="warn" action={<button type="button" className="btn-secondary" onClick={() => { clear(); setStatus(DISPUTE); setTab('findings'); }}>Review them</button>}>The AI disputes {plural(disputes, 'critical or secret finding')}. {disputes === 1 ? 'It stays' : 'They stay'} in the score until you decide.</Notice></div>}
      {saveError && <div className="mb-4"><Notice tone="error">The status could not be saved. Check your connection and try again.</Notice></div>}

      <Tabs<TabId> label="Scan results" value={tab} onChange={setTab} tabs={[
        { id: 'findings', label: 'Findings', count: d.findings.length }, { id: 'project', label: 'Project coverage' }, { id: 'architecture', label: 'Architecture' }, { id: 'owasp', label: 'OWASP Top 10' }, { id: 'accessibility', label: 'Accessibility', count: d.accessibility?.totalIssues },
        { id: 'hygiene', label: 'Hygiene', count: d.hygiene?.totalIssues }, { id: 'tests', label: 'Test pack' },
      ]}>
      {tab === 'project' && <ProjectPanel scan={scan} onOpen={(kind, name) => { clear(); setArea({ kind, name }); setTab('findings'); }} />}
      {tab === 'architecture' && <ArchitecturePanel scan={scan} />}
      {tab === 'owasp' && <OwaspPanel details={d} onOpen={openFinding} />}
      {tab === 'accessibility' && <AccessibilityPanel report={d.accessibility} />}
      {tab === 'hygiene' && <HygienePanel report={d.hygiene} />}
      {tab === 'tests' && <TestPackPanel scan={scan} />}
      {tab === 'findings' && <section className="panel" aria-label="Findings">
        <div className="flex flex-wrap items-center gap-3 border-b border-line p-4 sm:px-5">
          <h2 className="mr-auto text-base">{filtered ? `${visible.length} of ${plural(d.findings.length, 'finding')}` : `${plural(d.findings.length, 'finding')}, ${totalFindings(s)} unresolved`}</h2>
          <div className="relative w-full sm:w-56"><Search className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-muted" aria-hidden /><input type="search" aria-label="Search findings" placeholder="Search" className="field pl-9" value={query} onChange={(e) => setQuery(e.target.value)} /></div>
          {filters.map(([label, value, set, options]) => (
            <select key={label} aria-label={`Filter by ${label.toLowerCase()}`} className="field w-auto max-sm:flex-1" value={value} onChange={(e) => set(e.target.value)}><option value="">{label}: all</option>{options.map((o) => <option key={o}>{o}</option>)}</select>
          ))}
          {area && <button type="button" className="btn-secondary" aria-label={`Stop showing only ${area.name}`} onClick={() => setArea(null)}>{area.kind === 'module' ? 'Module' : 'Folder'}: {area.name}<X className="h-4 w-4" aria-hidden /></button>}
        </div>
        {visible.length ? (<>
          <ul className="divide-y divide-line">{visible.slice(0, shown).map((f) => <FindingRow key={f.id} finding={f} status={statusOf(f, d.findingStatus)} onStatus={(n) => void change(f.id, n)} open={open === f.id} onToggle={() => setOpen(open === f.id ? null : f.id)} diffsStayLocal={user?.isLocal === false} provider={s.aiProvider} undecided={awaitsDecision(f, d.findingStatus)} />)}</ul>
          {visible.length > shown && <div className="border-t border-line p-4 text-center"><button type="button" className="btn-secondary" onClick={() => setLimit(shown + PAGE)}>Show {Math.min(PAGE, visible.length - shown)} more of {visible.length - shown}</button></div>}
        </>
        ) : (
          <p className="px-6 py-12 text-center text-muted">{filtered ? <>No findings match. <button type="button" className="text-accent hover:underline" onClick={clear}>Clear filters</button></> : 'No issues were found by the engines that ran.'}</p>
        )}
      </section>}
      </Tabs>
    </>
  );
}
