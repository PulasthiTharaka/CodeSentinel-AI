import { AlertCircle, AlertOctagon, AlertTriangle, ArrowDownCircle, CheckCircle2, CircleSlash, Info, Loader2, ShieldCheck, Sparkles, XCircle, type LucideIcon } from 'lucide-react';
import type { ReactNode } from 'react';
import { scanModeDetail, scanModeLabel } from '../services/scanMode';
import type { EngineStatus, ScanSummary, Severity } from '../types';

const SEVERITY: Record<Severity, { icon: LucideIcon; cls: string }> = {
  Critical: { icon: AlertOctagon, cls: 'text-critical' },
  High: { icon: AlertTriangle, cls: 'text-high' },
  Medium: { icon: AlertCircle, cls: 'text-medium' },
  Low: { icon: ArrowDownCircle, cls: 'text-low' },
  Info: { icon: Info, cls: 'text-info' },
};

/** Color is always paired with an icon and a label. */
export function SeverityBadge({ severity }: { severity: Severity }) {
  const { icon: Icon, cls } = SEVERITY[severity];
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-sm font-medium">
      <Icon className={`h-4 w-4 shrink-0 ${cls}`} aria-hidden />
      {severity}
    </span>
  );
}

const ENGINE: Record<EngineStatus['state'], { icon: LucideIcon; cls: string; label: string }> = {
  ok: { icon: CheckCircle2, cls: 'text-good', label: 'Ran' },
  partial: { icon: AlertCircle, cls: 'text-medium', label: 'Partial' },
  skipped: { icon: CircleSlash, cls: 'text-muted', label: 'Skipped' },
  unavailable: { icon: CircleSlash, cls: 'text-muted', label: 'Not installed' },
  error: { icon: XCircle, cls: 'text-critical', label: 'Failed' },
};

export function EngineList({ engines }: { engines: EngineStatus[] }) {
  return (
    <ul className="divide-y divide-line">
      {engines.map((e) => {
        const { icon: Icon, cls, label } = ENGINE[e.state];
        return (
          <li key={e.id} className="flex gap-3 py-3 first:pt-0 last:pb-0">
            <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${cls}`} aria-hidden />
            <div className="min-w-0 text-sm">
              <p className="font-medium">{e.label} <span className="font-normal text-muted">{label}</span></p>
              <p className="text-muted">{e.message}</p>
            </div>
          </li>
        );
      })}
    </ul>
  );
}

export function PageHeader({ title, children, actions }: { title: ReactNode; children?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0 max-w-2xl">
        <h1 className="text-2xl [overflow-wrap:anywhere]">{title}</h1>
        {children && <div className="mt-1.5 text-muted">{children}</div>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </header>
  );
}

export function Notice({ tone = 'info', children, action }: { tone?: 'info' | 'error' | 'warn'; children: ReactNode; action?: ReactNode }) {
  const Icon = tone === 'info' ? Info : AlertTriangle;
  const cls = { info: 'border-accent/40 bg-accent/10', warn: 'border-medium/50 bg-medium/10', error: 'border-critical/50 bg-critical/10' }[tone];
  const icon = { info: 'text-accent', warn: 'text-medium', error: 'text-critical' }[tone];
  return (
    <div role={tone === 'error' ? 'alert' : 'status'} className={`flex flex-wrap items-center gap-x-4 gap-y-2 rounded-lg border px-4 py-3 text-sm ${cls}`}>
      <Icon className={`h-4 w-4 shrink-0 ${icon}`} aria-hidden />
      <div className="min-w-0 flex-1 basis-52">{children}</div>
      {action}
    </div>
  );
}

export const Spinner = ({ label = 'Loading' }: { label?: string }) => (
  <div role="status" className="flex items-center justify-center gap-2 py-20 text-sm text-muted">
    <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> {label}…
  </div>
);

export function Empty({ title, children, action }: { title: string; children: ReactNode; action?: ReactNode }) {
  return (
    <div className="panel px-6 py-14 text-center">
      <h2 className="text-lg">{title}</h2>
      <p className="mx-auto mt-2 max-w-md text-muted">{children}</p>
      {action && <div className="mt-5 flex flex-wrap justify-center gap-2">{action}</div>}
    </div>
  );
}

export const SampleTag = () => <span className="whitespace-nowrap rounded border border-line px-1.5 py-0.5 text-xs font-medium text-muted">Sample data</span>;

/** Shows whether AI took part in a scan, and which provider. */
export function ModeBadge({ scan }: { scan: Pick<ScanSummary, 'aiProvider' | 'aiModel'> }) {
  const Icon = scan.aiProvider ? Sparkles : ShieldCheck;
  return (
    <span title={scanModeDetail(scan)} className={`inline-flex items-center gap-1 whitespace-nowrap rounded border px-1.5 py-0.5 text-xs font-medium text-ink ${scan.aiProvider ? 'border-accent/50 bg-accent/10' : 'border-line bg-raised'}`}>
      <Icon className={`h-3 w-3 shrink-0 ${scan.aiProvider ? 'text-accent' : 'text-muted'}`} aria-hidden />{scanModeLabel(scan)}
    </span>
  );
}

export function Checkbox({ checked, onChange, label, hint, disabled }: { checked: boolean; onChange: (v: boolean) => void; label: string; hint?: string; disabled?: boolean }) {
  return (
    <label className={`flex items-start gap-3 ${disabled ? 'opacity-60' : 'cursor-pointer'}`}>
      <input type="checkbox" className="mt-1 h-4 w-4 shrink-0 accent-[rgb(var(--accent))]" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <span className="text-sm"><span className="font-medium">{label}</span>{hint && <span className="block text-muted">{hint}</span>}</span>
    </label>
  );
}
