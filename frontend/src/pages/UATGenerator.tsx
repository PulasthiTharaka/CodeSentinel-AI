import { FileSpreadsheet, Loader2 } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { ScanPicker, useSelectedScan } from '../components/ScanPicker';
import { Checkbox, Empty, Notice, PageHeader, SampleTag, Spinner } from '../components/ui';
import { useScans } from '../context/ScanContext';
import { api } from '../services/api';
import { plural } from '../services/format';
import { UAT_TYPES, type UatStatus } from '../types';

const STATUSES: UatStatus[] = ['Pending', 'Pass', 'Fail'];

export default function UATGenerator() {
  const { id, scan, setScan, select, error, loading } = useSelectedScan();
  const { setUatCases, setUatStatus, health } = useScans();
  /** null follows the scan, so a static-only project never calls an AI unasked. */
  const [aiChoice, setAiChoice] = useState<boolean | null>(null);
  const [focus, setFocus] = useState('');
  const [type, setType] = useState('');
  const [module, setModule] = useState('');
  const [busy, setBusy] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [message, setMessage] = useState<{ tone: 'error' | 'info'; text: string } | null>(null);

  if (loading) return <Spinner label="Loading test cases" />;
  if (error) return <Notice tone="error">The scan could not be loaded. Reload the page.</Notice>;
  if (!scan) return <Empty title="Scan a project first" action={<Link className="btn-primary" to="/scan">New scan</Link>}>Test cases are written from the routes and forms found in your code.</Empty>;

  const { summary, details } = scan;
  const cases = details.uatCases;
  const started = cases.some((c) => c.status !== 'Pending');
  const count = (s: UatStatus) => cases.filter((c) => c.status === s).length;
  const modules = [...new Set(cases.map((c) => c.module))];
  // A module from another scan, or one that is gone after regenerating, does not filter.
  const chosen = modules.includes(module) ? module : '';
  const shown = cases.filter((c) => (!type || c.type === type) && (!chosen || c.module === chosen));

  const ai = health?.ai.ready ? health.ai : null;
  const useAi = ai !== null && (aiChoice ?? summary.aiProvider !== null);

  const generate = async () => {
    setConfirming(false);
    setBusy(true);
    setMessage(null);
    try {
      const res = await api.generateUat({ projectName: summary.projectName, endpoints: details.endpoints, forms: details.forms, useAi, ...(focus.trim() ? { focus: focus.trim() } : {}) });
      setScan(await setUatCases(scan, res.cases));
      setMessage({ tone: 'info', text: res.generatedBy ? `${res.generatedBy} wrote ${plural(res.cases.length, 'test case')}.` : `${plural(res.cases.length, 'case')} built from the detected routes and forms, without AI.` });
    } catch (err) {
      setMessage({ tone: 'error', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  };
  const run = (fn: () => Promise<unknown>, text: string) => { setMessage(null); fn().catch((e) => { console.error(e); setMessage({ tone: 'error', text }); }); };

  return (
    <>
      <PageHeader title="UAT test cases" actions={<button type="button" className="btn-secondary" disabled={!cases.length} onClick={() => run(async () => (await import('../services/excelExport')).downloadUat(scan), 'The export failed. Try again.')}><FileSpreadsheet className="h-4 w-4" aria-hidden />Export for QA</button>}>
        <span className="flex flex-wrap items-center gap-2">{summary.projectName}: {count('Pass')} passed, {count('Fail')} failed, {count('Pending')} pending {summary.isDemo && <SampleTag />}</span>
      </PageHeader>
      <form className="panel mb-4 grid items-end gap-4 p-5 md:grid-cols-[1fr_1.4fr_auto]" onSubmit={(e) => { e.preventDefault(); if (started) setConfirming(true); else void generate(); }}>
        <ScanPicker id={id} onSelect={(n) => { setMessage(null); setConfirming(false); setAiChoice(null); select(n); }} />
        <div><label className="label" htmlFor="focus">Focus <span className="font-normal text-muted">(optional)</span></label><input id="focus" className="field" maxLength={500} placeholder="Refunds and discount codes" value={focus} onChange={(e) => setFocus(e.target.value)} /></div>
        <button className="btn-primary" disabled={busy}>{busy && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}{busy ? 'Writing cases' : cases.length ? 'Regenerate cases' : 'Generate cases'}</button>
        {ai && <div className="md:col-span-3"><Checkbox checked={useAi} onChange={setAiChoice} label={`Write cases with ${ai.label}`} hint="Sends the route and form names, not source code. Off uses the free built-in rules." /></div>}
      </form>
      <div className="space-y-3 [&:not(:empty)]:mb-4">
        {confirming && <Notice tone="warn" action={<div className="flex gap-2"><button type="button" className="btn-secondary" onClick={() => void generate()}>Replace cases</button><button type="button" className="btn-ghost" onClick={() => setConfirming(false)}>Keep them</button></div>}>Regenerating replaces these cases and their pass or fail results.</Notice>}
        {message && <Notice tone={message.tone}>{message.text}</Notice>}
      </div>
      {!cases.length ? <Empty title="No test cases yet">{details.endpoints.length + details.forms.length ? `${plural(details.endpoints.length, 'endpoint')} and ${plural(details.forms.length, 'form')} were found. Generate cases to cover them.` : 'No endpoints or forms were detected. Describe what to test in the focus field.'}</Empty> : (
        <div className="panel">
          <div className="flex flex-wrap items-center gap-3 border-b border-line p-4"><h2 className="mr-auto text-base">{plural(shown.length, 'case')}</h2>
            <select className="field w-auto max-w-48" aria-label="Filter by module" value={chosen} onChange={(e) => setModule(e.target.value)}><option value="">Module: all</option>{modules.map((m) => <option key={m} value={m}>{m} ({cases.filter((c) => c.module === m).length})</option>)}</select>
            <select className="field w-auto" aria-label="Filter by type" value={type} onChange={(e) => setType(e.target.value)}><option value="">Type: all</option>{UAT_TYPES.map((t) => <option key={t}>{t}</option>)}</select></div>
          <div className="relative overflow-x-auto">
            <table className="w-full min-w-[980px]">
              <thead className="border-b border-line"><tr>{['Test ID', 'Module', 'Scenario', 'Steps', 'Expected result', 'Priority', 'Status'].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
              <tbody className="divide-y divide-line">
                {shown.map((c) => (
                  <tr key={c.id}>
                    <td className="td whitespace-nowrap font-mono text-xs">{c.id}</td>
                    <td className="td">{c.module}</td>
                    <td className="td w-64"><p className="font-medium">{c.scenario}</p><p className="text-muted">{c.type}</p><p className="mt-1 text-muted">Given: {c.preconditions}</p></td>
                    <td className="td w-72"><ol className="list-decimal space-y-1 pl-4 marker:text-muted">{c.steps.map((s, i) => <li key={i}>{s}</li>)}</ol></td>
                    <td className="td w-60">{c.expectedResult}</td>
                    <td className="td">{c.priority}</td>
                    <td className="td"><select aria-label={`Result of ${c.id}`} className="field w-28" value={c.status} onChange={(e) => { const next = e.target.value as UatStatus; run(async () => setScan(await setUatStatus(scan, c.id, next)), 'The result could not be saved. Try again.'); }}>{STATUSES.map((s) => <option key={s}>{s}</option>)}</select></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </>
  );
}
