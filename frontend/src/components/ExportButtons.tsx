import { FileSpreadsheet, FileText, Loader2 } from 'lucide-react';
import { useState } from 'react';
import type { FullScan } from '../types';

type Kind = 'xlsx' | 'pdf';

/** Exporters are large, so they load on the first click. */
export function ExportButtons({ load, primary }: { load: () => Promise<FullScan | null>; primary?: boolean }) {
  const [busy, setBusy] = useState<Kind | null>(null);
  const [failed, setFailed] = useState(false);
  const run = async (kind: Kind) => {
    setBusy(kind);
    setFailed(false);
    try {
      const scan = await load();
      if (!scan) throw new Error('Scan unavailable');
      if (kind === 'xlsx') await (await import('../services/excelExport')).downloadExcel(scan);
      else await (await import('../services/pdfExport')).downloadPdf(scan);
    } catch (err) {
      console.error(err);
      setFailed(true);
    } finally {
      setBusy(null);
    }
  };
  const button = (kind: Kind, label: string, Icon: typeof FileText) => (
    <button type="button" className={primary && kind === 'xlsx' ? 'btn-primary' : 'btn-secondary'} disabled={busy !== null} onClick={() => run(kind)}>
      {busy === kind ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <Icon className="h-4 w-4" aria-hidden />}{label}
    </button>
  );
  return (
    <div className="flex flex-wrap items-center gap-2">
      {button('xlsx', 'Download Excel', FileSpreadsheet)}{button('pdf', 'Download PDF', FileText)}
      {failed && <span role="alert" className="text-sm text-critical">The export failed. Try again.</span>}
    </div>
  );
}
