import { Download, Loader2 } from 'lucide-react';
import { useState } from 'react';
import { plural } from '../services/format';
import { downloadPack, downloadPackFile, missingReason, PACK, type PackFile } from '../services/testPack';
import type { FullScan } from '../types';
import { Notice } from './ui';

export function TestPackPanel({ scan }: { scan: FullScan }) {
  const [busy, setBusy] = useState<PackFile | 'all' | null>(null);
  const [error, setError] = useState<string | null>(null);
  const run = async (what: PackFile | 'all') => {
    setBusy(what);
    setError(null);
    try {
      await (what === 'all' ? downloadPack(scan) : downloadPackFile(scan, what));
    } catch (err) {
      console.error(err);
      setError(what === 'load-test.k6.js' || what === 'all' ? 'The load test is written by the backend, which did not answer. Start the backend and try again. The other files can be downloaded without it.' : `${what} could not be made. Try again.`);
    } finally {
      setBusy(null);
    }
  };
  const icon = (what: PackFile | 'all') => (busy === what ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <Download className="h-4 w-4" aria-hidden />);
  const pages = scan.details.endpoints.filter((e) => e.method === 'PAGE').length;
  return (
    <section className="panel" aria-label="Test pack">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-line p-4 sm:px-5">
        <div className="min-w-0 max-w-2xl flex-1 basis-64">
          <h2 className="text-base">Test pack and CI files</h2>
          <p className="mt-1 text-sm text-muted">Built without AI from {plural(scan.details.endpoints.length - pages, 'API route')}, {plural(pages, 'page')} and {plural(scan.details.forms.length, 'form')}. Run it against a test copy of your app. Tests that change data are off until you allow them.</p>
        </div>
        <button type="button" className="btn-primary" disabled={busy !== null} onClick={() => void run('all')}>{icon('all')}Download all (ZIP)</button>
      </div>
      {error && <div className="px-4 pt-4 sm:px-5"><Notice tone="error">{error}</Notice></div>}
      <ul className="divide-y divide-line">
        {PACK.map((p) => { const missing = missingReason(scan, p.name); return (
          <li key={p.name} className="flex flex-wrap items-center gap-x-6 gap-y-3 p-4 sm:px-5">
            <div className="min-w-0 flex-1 basis-64"><h3 className="font-medium">{p.title}</h3><p className="text-sm text-muted">{p.about}</p>{missing && <p className="mt-1 text-sm">{missing}</p>}</div>
            <button type="button" className="btn-secondary font-mono text-xs" disabled={busy !== null || missing !== null} aria-label={`Download ${p.name}`} onClick={() => void run(p.name)}>{icon(p.name)}{p.name}</button>
          </li>
        ); })}
      </ul>
    </section>
  );
}
