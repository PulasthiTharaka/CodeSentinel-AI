import { CheckCircle2, CircleSlash, Loader2, Radar, XCircle } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { useScans } from '../context/ScanContext';
import { api, type LiveResult } from '../services/api';
import { formatDateTime, plural } from '../services/format';
import type { FullScan, LiveReport } from '../types';
import { Checkbox, Notice, SeverityBadge } from './ui';

const LOOPBACK = /^https?:\/\/(?:localhost|[\w-]+\.localhost|127(?:\.\d+){3}|\[::1\])(?::\d+)?(?:\/|$)/i;
/** The server asks for the same confirmation. */
export const needsConsent = (url: string) => url.trim() !== '' && !LOOPBACK.test(url.trim());
export const CONSENT = 'I own this site or have permission to test it';

const STATUS = { pass: { icon: CheckCircle2, cls: 'text-good', label: 'Passed' }, fail: { icon: XCircle, cls: 'text-critical', label: 'Failed' }, skipped: { icon: CircleSlash, cls: 'text-muted', label: 'Not checked' } } as const;

export function LiveChecks({ report }: { report: LiveReport }) {
  return (
    <ul className="divide-y divide-line">
      {report.checks.map((c) => {
        const { icon: Icon, cls, label } = STATUS[c.status];
        return (
          <li key={c.name} className="flex gap-3 py-2.5 text-sm">
            <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${cls}`} aria-hidden />
            <div className="min-w-0"><p className="font-medium">{c.name} <span className="font-normal text-muted">{label}</span></p><p className="text-muted [overflow-wrap:anywhere]">{c.detail}</p></div>
          </li>
        );
      })}
    </ul>
  );
}

/** Checks a running site and, if there is a scan, adds the results to it. */
export function LiveCheckPanel({ scan, onSaved }: { scan: FullScan | null; onSaved: (scan: FullScan) => void }) {
  const { health, saveLive } = useScans();
  const [url, setUrl] = useState('http://localhost:3000');
  const [authorized, setAuthorized] = useState(false);
  const [save, setSave] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<(LiveResult & { savedTo: string | null }) | null>(null);
  const consent = needsConsent(url);
  const limited = health?.liveCheck && !health.liveCheck.anyHost;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const r = await api.liveCheck(url.trim(), consent && authorized);
      setResult({ ...r, savedTo: null });
      if (scan && save) {
        try {
          onSaved(await saveLive(scan, r));
          setResult({ ...r, savedTo: scan.summary.scanId });
        } catch (err) {
          console.error(err);
          setError('The check finished, but its results could not be added to the scan.');
        }
      }
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const last = scan?.details.live;
  return (
    <section className="panel mt-8" aria-label="Live app check">
      <div className="border-b border-line p-4 sm:px-5"><h2 className="text-base">Live app check</h2>
        <p className="mt-1 max-w-3xl text-sm text-muted">Looks at a running app from the outside: security headers, cookies, CORS, exposed files and shown versions. It sends about 15 read-only requests and changes nothing.</p></div>
      <div className="grid gap-x-8 gap-y-5 p-4 sm:p-5 lg:grid-cols-[320px_1fr]">
        <form className="space-y-4" onSubmit={submit}>
          <div><label className="label" htmlFor="live-url">Address of the running app</label>
            <input id="live-url" type="url" required pattern="https?://.+" className="field font-mono" placeholder="https://staging.example.com" value={url} onChange={(e) => { setUrl(e.target.value); setAuthorized(false); }} />
            {limited && <p className="mt-1.5 text-sm text-muted">This server may check: {health!.liveCheck!.hosts.join(', ') || 'no sites yet'}.</p>}</div>
          {consent && <Checkbox checked={authorized} onChange={setAuthorized} label={CONSENT} />}
          {scan && <Checkbox checked={save} onChange={setSave} label={`Add the results to ${scan.summary.projectName}`} hint="They then count in its score, Excel and PDF. An earlier check is replaced." />}
          <button className="btn-primary w-full" disabled={busy || (consent && !authorized)}>{busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <Radar className="h-4 w-4" aria-hidden />}{busy ? 'Checking' : 'Check live app'}</button>
        </form>
        <div className="min-w-0 space-y-4" aria-live="polite">
          {error && <Notice tone="error">{error}</Notice>}
          {result ? <>
            <p className="text-sm"><span className="font-medium">{plural(result.findings.length, 'finding')}</span> at <span className="font-mono text-xs [overflow-wrap:anywhere]">{result.report.target}</span>.{result.savedTo && <> Added to the scan. <Link className="text-accent hover:underline" to={`/scans/${result.savedTo}`}>View scan</Link></>}</p>
            {result.findings.length > 0 && <ul className="space-y-2">{result.findings.map((f) => <li key={f.id} className="flex flex-wrap gap-x-4 gap-y-1 text-sm"><span className="w-20 shrink-0"><SeverityBadge severity={f.severity} /></span><span className="min-w-0 flex-1 basis-52 [overflow-wrap:anywhere]">{f.title}<span className="block text-muted">{f.recommendation}</span></span></li>)}</ul>}
            <LiveChecks report={result.report} />
          </> : last && !busy ? <><p className="text-sm text-muted">Last check of this scan: {formatDateTime(last.checkedAt)}, {last.target}</p><LiveChecks report={last} /></> : !busy && !error && <p className="text-sm text-muted">No live check yet.</p>}
        </div>
      </div>
    </section>
  );
}
