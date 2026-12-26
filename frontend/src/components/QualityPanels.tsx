import { hygieneMetrics } from '../services/hygieneMetrics';
import { plural } from '../services/format';
import type { A11yReport, HygieneReport, QualityIssue } from '../types';
import { Empty, SeverityBadge } from './ui';

const ScanAgain = ({ title }: { title: string }) => <Empty title={title}>This scan was made before these checks existed. Scan the project again to see them.</Empty>;

/** Issues grouped by rule, since one rule has one fix. */
function IssueGroups({ issues, total }: { issues: QualityIssue[]; total: number }) {
  const groups = new Map<string, QualityIssue[]>();
  for (const i of issues) groups.set(i.rule, [...(groups.get(i.rule) ?? []), i]);
  return (
    <>
      <ul className="divide-y divide-line">
        {[...groups].map(([rule, list]) => {
          const first = list[0]!;
          return (
            <li key={rule} className="p-4 sm:px-5">
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
                <h3 className="mr-auto font-medium">{rule}</h3>
                <span className="text-sm text-muted">{plural(list.length, 'place')} · {first.reference}</span>
                <SeverityBadge severity={first.severity} />
              </div>
              <p className="mt-1 max-w-3xl text-sm"><span className="font-medium">How to fix: </span>{first.recommendation}</p>
              <ul className="mt-3 space-y-1.5 text-sm">
                {list.map((i, n) => (
                  <li key={`${i.file}:${i.line}:${n}`} className="[overflow-wrap:anywhere]">
                    <span className="font-mono text-xs text-muted">{i.file}:{i.line}</span> {i.detail}
                  </li>
                ))}
              </ul>
            </li>
          );
        })}
      </ul>
      {total > issues.length && <p className="border-t border-line px-5 py-3 text-sm text-muted">Showing {issues.length} of {total}. Repeats beyond the limit are counted but not listed.</p>}
    </>
  );
}

export function AccessibilityPanel({ report }: { report: A11yReport | undefined }) {
  if (!report) return <ScanAgain title="Accessibility was not checked" />;
  if (!report.elementsChecked) return <Empty title="No interface files found">This check reads JSX, HTML, Vue, Svelte and PHP templates.</Empty>;
  return (
    <section className="panel" aria-label="Accessibility issues">
      <div className="border-b border-line p-4 sm:px-5">
        <h2 className="text-base">{report.totalIssues ? plural(report.totalIssues, 'accessibility issue') : 'No accessibility issues found'}</h2>
        <p className="mt-1 max-w-3xl text-sm text-muted">Checked {plural(report.elementsChecked, 'element')} in {plural(report.filesChecked, 'file')}. This reads the code only. Colors and sizes set in CSS files need a check in the browser.</p>
      </div>
      <IssueGroups issues={report.issues} total={report.totalIssues} />
    </section>
  );
}

export function HygienePanel({ report }: { report: HygieneReport | undefined }) {
  if (!report) return <ScanAgain title="Hygiene was not checked" />;
  return (
    <div className="grid items-start gap-4 lg:grid-cols-[1fr_340px]">
      <section className="panel" aria-label="Hygiene issues">
        <h2 className="border-b border-line p-4 text-base sm:px-5">{report.totalIssues ? plural(report.totalIssues, 'hygiene issue') : 'No hygiene issues found'}</h2>
        <IssueGroups issues={report.issues} total={report.totalIssues} />
      </section>
      <section className="panel p-5 max-lg:order-first">
        <h2 className="mb-3 text-base">Metrics</h2>
        <dl className="space-y-2 text-sm">
          {hygieneMetrics(report.metrics).map(([name, value]) => (
            <div key={name} className="flex justify-between gap-4"><dt className="shrink-0 text-muted">{name}</dt><dd className="text-right font-medium tabular-nums [overflow-wrap:anywhere]">{typeof value === 'number' ? value.toLocaleString() : value}</dd></div>
          ))}
        </dl>
      </section>
    </div>
  );
}
