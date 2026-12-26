import { useState } from 'react';
import { plural } from '../services/format';
import { areaRows, coverageFacts, type AreaKind } from '../services/projectStats';
import { scoreLabel } from '../services/scoring';
import type { ApiLink, FullScan, LicenseKind, SupplyChainReport } from '../types';
import { LiveChecks } from './LiveCheckPanel';
import { Empty, Notice } from './ui';

const TONE = { good: 'bg-good', medium: 'bg-medium', high: 'bg-high', critical: 'bg-critical' } as const;
const STATE: Record<ApiLink['state'], string> = { matched: 'Route found', missing: 'No such route', 'wrong-method': 'Wrong method', unknown: 'Unknown' };
const LINKS_SHOWN = 50;

function Breakdown({ scan, onOpen }: { scan: FullScan; onOpen: (kind: AreaKind, name: string) => void }) {
  const [kind, setKind] = useState<AreaKind>('module');
  const rows = areaRows(scan, kind);
  const most = Math.max(1, ...rows.map((r) => r.lines));
  return (
    <section className="panel" aria-label="Breakdown">
      <div className="flex flex-wrap items-center gap-3 border-b border-line p-4 sm:px-5">
        <div className="mr-auto"><h2 className="text-base">Breakdown</h2><p className="text-sm text-muted">Unresolved findings and scores. Select a name to see its findings.</p></div>
        <div role="group" aria-label="Group by" className="flex rounded-lg border border-line p-0.5">
          {(['module', 'folder'] as const).map((k) => (
            <button key={k} type="button" aria-pressed={kind === k} onClick={() => setKind(k)} className={`min-h-9 rounded-md px-3 text-sm font-medium ${kind === k ? 'bg-raised text-ink' : 'text-muted hover:text-ink'}`}>{k === 'module' ? 'By module' : 'By folder'}</button>
          ))}
        </div>
      </div>
      <div className="relative overflow-x-auto">
        <table className="w-full min-w-[920px]">
          <thead className="border-b border-line"><tr>
            <th className="th">{kind === 'module' ? 'Module' : 'Folder'}</th><th className="th">Score</th>
            {['Files', 'Lines', 'Critical', 'High', 'Unresolved', 'OWASP', 'Accessibility', 'Hygiene'].map((h) => <th key={h} className="th text-right">{h}</th>)}
          </tr></thead>
          <tbody className="divide-y divide-line">
            {rows.map((r) => {
              const { tone, label } = scoreLabel(r.score);
              return (
                <tr key={r.name} className="hover:bg-raised/40">
                  <td className={`td max-w-72 [overflow-wrap:anywhere] ${kind === 'folder' ? 'font-mono text-xs' : 'font-medium'}`}>
                    {r.findings ? <button type="button" className="text-left text-accent hover:underline" onClick={() => onOpen(kind, r.name)}>{r.name}</button> : r.name}</td>
                  <td className="td w-40"><div className="flex items-center gap-2" title={label}><span className="w-7 tabular-nums">{r.score}</span>
                    <span className="h-1.5 flex-1 overflow-hidden rounded-full bg-raised" aria-hidden><span className={`block h-full rounded-full ${TONE[tone]}`} style={{ width: `${Math.max(2, r.score)}%` }} /></span></div></td>
                  <td className="td text-right tabular-nums">{r.files.toLocaleString()}</td>
                  <td className="td text-right tabular-nums"><span className="inline-flex items-center justify-end gap-2"><span className="h-1.5 w-12 overflow-hidden rounded-full bg-raised" aria-hidden><span className="block h-full rounded-full bg-low" style={{ width: `${(r.lines / most) * 100}%` }} /></span>{r.lines.toLocaleString()}</span></td>
                  {[r.severities.Critical, r.severities.High, r.findings, r.owasp, r.accessibility, r.hygiene].map((n, i) => <td key={i} className={`td text-right tabular-nums ${n ? '' : 'text-muted'}`}>{n}</td>)}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <p className="border-t border-line px-5 py-3 text-sm text-muted">OWASP counts the Top 10 categories with unresolved findings.</p>
    </section>
  );
}

function Connections({ scan }: { scan: FullScan }) {
  const [all, setAll] = useState(false);
  const { items, apiCalls, matched, collections } = scan.details.project!.links;
  if (!apiCalls && !collections.length) return null;
  const shown = all ? items : items.slice(0, LINKS_SHOWN);
  return (
    <section className="panel" aria-label="Connections">
      <div className="border-b border-line p-4 sm:px-5"><h2 className="text-base">Connections</h2>
        <p className="text-sm text-muted">{matched} of {plural(apiCalls, 'API call')} in the frontend lead to a route in this project. Broken ones come first.</p></div>
      {shown.length > 0 && <div className="relative overflow-x-auto">
        <table className="w-full min-w-[1000px]">
          <thead className="border-b border-line"><tr>{['Request', 'Sent from', 'Result', 'Route file', 'Sign-in', 'Data'].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody className="divide-y divide-line">
            {shown.map((l, i) => (
              <tr key={i}>
                <td className="td font-mono text-xs [overflow-wrap:anywhere]">{l.method} {l.path}</td>
                <td className="td font-mono text-xs text-muted [overflow-wrap:anywhere]">{l.file}:{l.line}</td>
                <td className={`td whitespace-nowrap ${l.state === 'matched' ? '' : 'font-medium text-critical'}`}>{STATE[l.state]}</td>
                <td className="td font-mono text-xs text-muted [overflow-wrap:anywhere]">{l.routeFile ?? '–'}</td>
                <td className="td whitespace-nowrap">{l.state !== 'matched' ? '–' : l.signIn ? 'Checked' : 'Not seen'}</td>
                <td className="td min-w-24">{l.data.join(', ') || '–'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>}
      {items.length > shown.length && <div className="border-t border-line p-4 text-center"><button type="button" className="btn-secondary" onClick={() => setAll(true)}>Show all {items.length}</button></div>}
      {collections.length > 0 && (
        <div className="border-t border-line p-4 text-sm sm:px-5"><h3 className="font-medium">Firestore collections</h3>
          <ul className="mt-2 flex flex-wrap gap-x-6 gap-y-1.5">{collections.map((c) => <li key={c.name}><span className="font-mono text-xs">{c.name}</span> <span className={c.rules ? 'text-muted' : 'font-medium text-critical'}>{c.rules ? 'has a rule' : 'no matching rule'}</span></li>)}</ul></div>
      )}
    </section>
  );
}

const KIND: Record<LicenseKind, string> = { restricted: 'Limits commercial use', copyleft: 'Copyleft', 'weak-copyleft': 'With conditions', unknown: 'Not stated', permissive: 'Permissive' };

function SupplyChain({ report: r }: { report: SupplyChainReport }) {
  return (
    <section className="panel" aria-label="Packages and licenses">
      <div className="border-b border-line p-4 sm:px-5"><h2 className="text-base">Packages and licenses</h2>
        <p className="text-sm text-muted">{r.packages ? `${plural(r.packages, 'package')}, read from the ${r.basis}.` : 'Licenses could not be read, because there is no lockfile and npm could not be reached.'} {plural(r.unpinned, 'loose version')}, {plural(r.deprecated, 'deprecated package')}.</p></div>
      {r.licenses.length > 0 && <div className="relative overflow-x-auto"><table className="w-full min-w-[560px]">
        <thead className="border-b border-line"><tr>{['License', 'Kind', 'Packages', 'Examples'].map((h) => <th key={h} className={`th ${h === 'Packages' ? 'text-right' : ''}`}>{h}</th>)}</tr></thead>
        <tbody className="divide-y divide-line">{r.licenses.map((l) => <tr key={l.name}><td className="td font-medium [overflow-wrap:anywhere]">{l.name}</td><td className={`td whitespace-nowrap ${l.kind === 'copyleft' || l.kind === 'restricted' ? 'font-medium text-critical' : 'text-muted'}`}>{KIND[l.kind]}</td><td className="td text-right tabular-nums">{l.packages}</td><td className="td font-mono text-xs text-muted [overflow-wrap:anywhere]">{l.examples.join(', ')}</td></tr>)}</tbody>
      </table></div>}
      {r.installScripts.length > 0 && <p className="border-t border-line p-4 text-sm sm:px-5"><span className="font-medium">Run a script while they are installed: </span><span className="font-mono text-xs text-muted [overflow-wrap:anywhere]">{r.installScripts.join(', ')}</span></p>}
    </section>
  );
}

export function ProjectPanel({ scan, onOpen }: { scan: FullScan; onOpen: (kind: AreaKind, name: string) => void }) {
  const p = scan.details.project;
  if (!p) return <Empty title="Coverage was not recorded">This scan was made before whole-project analysis existed. Scan the project again to see it.</Empty>;
  const { skipped, languages, ai, statement } = p.coverage;
  return (
    <div className="space-y-4">
      <section className="panel p-5 sm:p-6">
        <h2 className="text-base">Coverage</h2>
        <p className="mt-2 max-w-3xl">{statement}</p>
        {ai && ai.missedHighRisk.length > 0 && (
          <div className="mt-4"><Notice tone="warn">{plural(ai.highRisk - ai.highRiskAudited, 'high-risk file was', 'high-risk files were')} not read by the AI and got static checks only.
            <details className="mt-1"><summary className="cursor-pointer font-medium">Show files</summary><ul className="mt-2 space-y-1 font-mono text-xs">{ai.missedHighRisk.map((f) => <li key={f} className="[overflow-wrap:anywhere]">{f}</li>)}</ul></details></Notice></div>
        )}
        <dl className="mt-5 grid gap-x-10 gap-y-3 text-sm sm:grid-cols-2 xl:grid-cols-4">
          {coverageFacts(scan.details).map(([k, v]) => <div key={k}><dt className="text-muted">{k}</dt><dd className="font-medium">{v}</dd></div>)}
        </dl>
      </section>
      <Breakdown scan={scan} onOpen={onOpen} />
      <Connections scan={scan} />
      {p.supplyChain && <SupplyChain report={p.supplyChain} />}
      {scan.details.live && <section className="panel p-5" aria-label="Live app check"><h2 className="text-base">Live app check</h2><p className="mb-2 font-mono text-xs text-muted [overflow-wrap:anywhere]">{scan.details.live.target}</p><LiveChecks report={scan.details.live} /></section>}
      <div className="grid items-start gap-4 lg:grid-cols-3">
        {p.parts.length > 0 && <section className="panel p-5"><h2 className="mb-3 text-base">Parts</h2><ul className="space-y-3 text-sm">{p.parts.map((x) => <li key={x.path}><p className="font-medium">{x.kind} <span className="font-mono text-xs font-normal text-muted [overflow-wrap:anywhere]">{x.path}</span></p><p className="text-muted">{x.stack.join(', ')}</p></li>)}</ul></section>}
        <section className="panel p-5"><h2 className="mb-3 text-base">Languages</h2>
          <dl className="space-y-1.5 text-sm">{languages.map((l) => <div key={l.name} className="flex justify-between gap-4"><dt>{l.name}{l.rules !== undefined && <span className="block text-muted">{l.rules ? `${plural(l.rules, 'rule')}, ${plural(l.findings ?? 0, 'finding')}` : 'Secrets only'}</span>}</dt><dd className="text-right tabular-nums text-muted">{plural(l.files, 'file')}, {plural(l.lines, 'line')}</dd></div>)}</dl></section>
        <section className="panel p-5"><h2 className="mb-3 text-base">Left out</h2>
          {skipped.length ? <dl className="space-y-1.5 text-sm">{skipped.map((g) => <div key={g.reason} className="flex justify-between gap-4"><dt>{g.reason}</dt><dd className="text-right tabular-nums text-muted">{[g.files && plural(g.files, 'file'), g.folders && `${plural(g.folders, 'folder')} not opened`].filter(Boolean).join(', ')}</dd></div>)}</dl> : <p className="text-sm text-muted">Nothing was left out.</p>}</section>
      </div>
    </div>
  );
}
