import { Download, Loader2, Play, Square } from 'lucide-react';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { LatencyChart, RateChart } from '../components/Charts';
import { CopyButton } from '../components/CopyButton';
import { LiveCheckPanel } from '../components/LiveCheckPanel';
import { ScanPicker, useSelectedScan } from '../components/ScanPicker';
import { Checkbox, Notice, PageHeader, SampleTag, Spinner } from '../components/ui';
import { useScans } from '../context/ScanContext';
import { demoLoadResult } from '../data/demoData';
import { api } from '../services/api';
import { download, plural } from '../services/format';
import type { LoadRunResult, LoadStep, LoadTestConfig } from '../types';

function Results({ result }: { result: LoadRunResult }) {
  const s = result.summary;
  const stats: [string, string][] = [['p95 response', `${s.p95} ms`], ['p99 response', `${s.p99} ms`], ['Average', `${s.avg} ms`], ['Requests per second', String(s.rps)], ['Total requests', s.requests.toLocaleString()], ['Error rate', `${s.errorRate}%`]];
  return (
    <>
      <dl className="panel grid grid-cols-2 gap-x-6 gap-y-5 p-5 sm:grid-cols-3 lg:grid-cols-6">
        {stats.map(([k, val]) => <div key={k}><dt className="text-sm text-muted">{k}</dt><dd className="text-xl font-semibold tabular-nums">{val}</dd></div>)}
      </dl>
      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <LatencyChart timeline={result.timeline} />
        <RateChart timeline={result.timeline} field="rps" title="Requests per second" unit="Requests" color="low" />
        <RateChart timeline={result.timeline} field="errorRate" title="Error rate" unit="Errors %" color="critical" />
      </div>
    </>
  );
}

export default function LoadTesting() {
  const { health } = useScans();
  const { id, scan, setScan, select, loading, error: scanError } = useSelectedScan();
  const [cfg, setCfg] = useState<LoadTestConfig>({ targetUrl: 'http://localhost:3000', vus: 20, durationSec: 60, rampUpSec: 15 });
  /** null follows the scan, so a static-only project never calls an AI unasked. */
  const [aiChoice, setAiChoice] = useState<boolean | null>(null);
  const [includeWrites, setIncludeWrites] = useState(false);
  const [plan, setPlan] = useState<{ script: string; steps: LoadStep[]; note: string | null; cfg: LoadTestConfig } | null>(null);
  const [busy, setBusy] = useState<'script' | 'run' | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ data: LoadRunResult; sample: boolean } | null>(null);
  const abort = useRef<AbortController | null>(null);
  useEffect(() => () => abort.current?.abort(), []);
  useEffect(() => { setPlan(null); setAiChoice(null); }, [id]);

  if (loading) return <Spinner label="Loading endpoints" />;
  const endpoints = (scan?.details.endpoints ?? []).filter((e) => e.method !== 'PAGE');
  const ai = health?.ai.ready ? health.ai : null;
  const useAi = ai !== null && (aiChoice ?? (scan?.summary.aiProvider ?? null) !== null);
  const num = (key: 'vus' | 'durationSec' | 'rampUpSec', label: string, min: number, max: number) => (
    <div><label className="label" htmlFor={key}>{label}</label><input id={key} className="field tabular-nums" type="number" required min={min} max={max} value={Number.isNaN(cfg[key]) ? '' : cfg[key]} onChange={(e) => setCfg({ ...cfg, [key]: e.target.valueAsNumber })} /></div>
  );
  const generate = async (e: FormEvent) => {
    e.preventDefault();
    setBusy('script');
    setError(null);
    try { setPlan({ ...(await api.loadScript({ config: cfg, endpoints, useAi, includeWrites })), cfg }); } catch (err) { setError((err as Error).message); } finally { setBusy(null); }
  };
  const run = async () => {
    if (!plan) return;
    setBusy('run');
    setError(null);
    abort.current = new AbortController();
    try { setResult({ data: await api.runLoadTest({ config: plan.cfg, steps: plan.steps }, abort.current.signal), sample: false }); } catch (err) { if ((err as Error).name !== 'AbortError') setError((err as Error).message); } finally { setBusy(null); }
  };
  const canRun = Boolean(health?.k6 && health.k6Runner);

  return (
    <>
      <PageHeader title="Load testing">Generate a k6 script from the endpoints in your code. Only test systems you own or have permission to test.</PageHeader>
      <div className="grid gap-4 lg:grid-cols-[340px_1fr]">
        <form className="panel h-fit space-y-4 p-5" onSubmit={generate}>
          {id && <ScanPicker id={id} onSelect={select} />}
          <p className="text-sm text-muted">{scanError ? 'This scan could not be loaded, so the script will only request /.' : endpoints.length ? `${plural(endpoints.length, 'endpoint')} detected.` : 'No endpoints detected. The script will only request /.'}</p>
          <div><label className="label" htmlFor="target">Target URL</label><input id="target" className="field font-mono" type="url" required pattern="https?://.+" placeholder="https://staging.example.com" value={cfg.targetUrl} onChange={(e) => setCfg({ ...cfg, targetUrl: e.target.value })} /></div>
          {num('vus', 'Virtual users', 1, 10000)}
          <div className="grid grid-cols-2 gap-3">{num('durationSec', 'Duration (s)', 5, 7200)}{num('rampUpSec', 'Ramp-up (s)', 0, Math.max(0, (cfg.durationSec || 1) - 1))}</div>
          <Checkbox checked={includeWrites} onChange={setIncludeWrites} label="Include write requests" hint="POST, PUT and DELETE change data on the target." />
          {ai && <Checkbox checked={useAi} onChange={setAiChoice} label={`Plan traffic with ${ai.label}`} hint="Sends the endpoint list, not source code. Off uses the free built-in rules." />}
          <button className="btn-primary w-full" disabled={busy !== null}>{busy === 'script' && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}{busy === 'script' ? 'Generating' : 'Generate script'}</button>
        </form>
        <section className="panel flex min-h-80 min-w-0 flex-col" aria-label="k6 script">
          <div className="flex flex-wrap items-center gap-2 border-b border-line p-4"><h2 className="mr-auto text-base">load-test.k6.js</h2>
            {plan && <><CopyButton text={plan.script} label="Copy script" /><button type="button" className="btn-secondary" onClick={() => download(plan.script, 'load-test.k6.js', 'text/javascript')}><Download className="h-4 w-4" aria-hidden />Download</button></>}</div>
          {plan ? <pre tabIndex={0} aria-label="Script source" className="max-h-[480px] flex-1 overflow-auto bg-canvas p-4 font-mono text-[12.5px] leading-5">{plan.script}</pre>
            : <p className="m-auto max-w-sm p-8 text-center text-muted">Set your target and load, then generate a script you can run anywhere k6 is installed.</p>}
          {plan?.note && <p className="border-t border-line p-4 text-sm text-muted">{plan.note}</p>}
        </section>
      </div>
      {error && <div className="mt-4"><Notice tone="error">{error}</Notice></div>}
      <section className="mt-8">
        <div className="mb-4 flex flex-wrap items-center gap-3">
          <h2 className="mr-auto flex items-center gap-2 text-lg">Results {result?.sample && <SampleTag />}</h2>
          {busy === 'run' ? <button type="button" className="btn-secondary" onClick={() => abort.current?.abort()}><Square className="h-4 w-4" aria-hidden />Stop test</button>
            : canRun && <button type="button" className="btn-primary" disabled={!plan || busy !== null} onClick={run}><Play className="h-4 w-4" aria-hidden />Run test here</button>}
          {!result && busy !== 'run' && <button type="button" className="btn-secondary" onClick={() => setResult({ data: demoLoadResult, sample: true })}>Show sample results</button>}
        </div>
        {busy === 'run' ? <Spinner label={`Running for about ${plan!.cfg.durationSec} seconds`} /> : result ? <Results result={result.data} /> : (
          <p className="panel p-6 text-muted">{canRun ? `Generate a script, then run it here. This server can test ${health!.k6Limits.hosts.join(', ')}.`
            : !health ? 'The server is not reachable, so tests cannot run from here.'
            : !health.k6 ? 'k6 is not installed on the server. Download the script and run it with "k6 run load-test.k6.js".' : 'k6 is installed, but the runner is off. Set K6_RUNNER_ENABLED=true in backend/.env to run tests from here.'}</p>
        )}
      </section>
      <LiveCheckPanel key={id} scan={scan} onSaved={setScan} />
    </>
  );
}
