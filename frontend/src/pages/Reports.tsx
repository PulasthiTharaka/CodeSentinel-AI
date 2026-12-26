import { Link } from 'react-router-dom';
import { ExportButtons } from '../components/ExportButtons';
import { ScanPicker, useSelectedScan } from '../components/ScanPicker';
import { Empty, ModeBadge, Notice, PageHeader, SampleTag, Spinner } from '../components/ui';
import { formatDateTime, plural } from '../services/format';
import { totalFindings } from '../services/scoring';

export default function Reports() {
  const { id, scan, select, error, loading } = useSelectedScan();
  if (loading) return <Spinner label="Loading reports" />;
  if (error) return <Notice tone="error">The scan could not be loaded. Reload the page.</Notice>;
  if (!scan) return <Empty title="Nothing to export yet" action={<Link className="btn-primary" to="/scan">New scan</Link>}>Reports are created from finished scans.</Empty>;
  const { summary: s, details: d } = scan;
  return (
    <>
      <PageHeader title="Reports">Files are created in your browser and include the current status of every issue.</PageHeader>
      <div className="panel max-w-3xl divide-y divide-line">
        <div className="p-5 sm:p-6"><ScanPicker id={id} onSelect={select} />
          <p className="mt-3 flex flex-wrap items-center gap-2 text-sm text-muted">{formatDateTime(s.createdAt)}. Health {s.healthScore}/100, {plural(totalFindings(s), 'unresolved finding')}, {plural(d.uatCases.length, 'UAT case')}. <ModeBadge scan={s} /> {s.isDemo && <SampleTag />}</p></div>
        <dl className="grid gap-6 p-5 text-sm sm:grid-cols-2 sm:p-6">
          <div><dt className="font-medium">Excel workbook</dt><dd className="mt-1 text-muted">For the people doing the work: summary, every finding with its fix code, UAT cases, load test plan and status tracking.</dd></div>
          <div><dt className="font-medium">PDF report</dt><dd className="mt-1 text-muted">For managers and clients: score, scan mode, severity charts, critical findings and a prioritized checklist.</dd></div>
        </dl>
        <div className="p-5 sm:p-6"><ExportButtons load={async () => scan} primary /></div>
      </div>
    </>
  );
}
