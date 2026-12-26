import { AlertTriangle, CheckCircle2, CircleSlash, XCircle, type LucideIcon } from 'lucide-react';
import { useState } from 'react';
import { plural } from '../services/format';
import { EDITIONS, owaspMatrix, type Edition, type OwaspStatus } from '../services/owasp';
import type { ScanDetails } from '../types';

const STATUS: Record<OwaspStatus, { icon: LucideIcon; cls: string }> = {
  Pass: { icon: CheckCircle2, cls: 'text-good' },
  Warning: { icon: AlertTriangle, cls: 'text-medium' },
  Fail: { icon: XCircle, cls: 'text-critical' },
  'Not checked': { icon: CircleSlash, cls: 'text-muted' },
};

export function OwaspPanel({ details, onOpen }: { details: ScanDetails; onOpen: (findingId: string) => void }) {
  const [edition, setEdition] = useState<Edition>('2025');
  return (
    <section className="panel" aria-label="OWASP Top 10">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-line p-4 sm:px-5">
        <div className="min-w-0 max-w-3xl flex-1 basis-72"><h2 className="text-base">OWASP Top 10:{edition}</h2>
        <p className="mt-1 text-sm text-muted">Fail means an unresolved critical or high finding. Pass means that the checks which ran found nothing, not that the project is certified.</p></div>
        <div role="group" aria-label="Edition" className="flex rounded-lg border border-line p-0.5">
          {EDITIONS.map((e) => <button key={e} type="button" aria-pressed={edition === e} onClick={() => setEdition(e)} className={`min-h-9 rounded-md px-3 text-sm font-medium ${edition === e ? 'bg-raised text-ink' : 'text-muted hover:text-ink'}`}>{e}{e === '2021' && ' (legacy)'}</button>)}
        </div>
      </div>
      <ul className="divide-y divide-line">
        {owaspMatrix(details, edition).map((row) => {
          const { icon: Icon, cls } = STATUS[row.status];
          return (
            <li key={row.id} className="grid grid-cols-[1fr_auto] gap-x-5 gap-y-2 p-4 sm:grid-cols-[3rem_1fr_8rem] sm:px-5">
              <span className="font-mono text-sm text-muted sm:pt-0.5">{row.id}</span>
              <div className="min-w-0 max-sm:col-span-2 max-sm:row-start-2">
                <h3 className="font-medium">{row.name}</h3>
                <p className="text-sm text-muted">{row.checks}</p>
                <p className="mt-1 text-sm [overflow-wrap:anywhere]">{row.why}</p>
                {row.findings.length > 0 && (
                  <ul className="mt-2 space-y-1 text-sm">
                    {row.findings.slice(0, 5).map((f) => <li key={f.id}><button type="button" className="text-left text-accent hover:underline [overflow-wrap:anywhere]" onClick={() => onOpen(f.id)}>{f.title}</button> <span className="text-muted">{f.severity}</span></li>)}
                    {row.findings.length > 5 && <li className="text-muted">and {row.findings.length - 5} more</li>}
                  </ul>
                )}
              </div>
              <div className="max-sm:flex max-sm:items-center max-sm:gap-3">
                <span className="inline-flex items-center gap-1.5 text-sm font-medium"><Icon className={`h-4 w-4 ${cls}`} aria-hidden />{row.status}</span>
                <p className="text-sm text-muted">{row.findings.length ? plural(row.findings.length, 'finding') : row.resolved ? `${row.resolved} resolved` : ''}</p>
              </div>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
