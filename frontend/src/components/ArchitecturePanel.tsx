import { Download, Loader2 } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { useTheme } from '../context/ThemeContext';
import { buildArchitecture } from '../services/architecture';
import { download, fileSafe, plural } from '../services/format';
import type { FullScan } from '../types';
import { CopyButton } from './CopyButton';
import { Empty, Notice, Spinner } from './ui';

let counter = 0;
/** Mermaid's own drawing area can be too small and cut off the outer nodes, so it is measured again. */
function withFullArea(svg: string): string {
  const box = document.createElement('div');
  box.style.cssText = 'position:absolute;left:-99999px;top:0;visibility:hidden';
  box.innerHTML = svg;
  document.body.append(box);
  try {
    const image = box.querySelector('svg')!;
    const { x, y, width, height } = image.getBBox();
    if (!width || !height) return svg;
    const pad = 16;
    const [w, h] = [Math.ceil(width) + 2 * pad, Math.ceil(height) + 2 * pad];
    image.setAttribute('viewBox', `${Math.floor(x) - pad} ${Math.floor(y) - pad} ${w} ${h}`);
    image.setAttribute('width', String(w));
    image.setAttribute('height', String(h));
    return image.outerHTML;
  } finally {
    box.remove();
  }
}

/** Mermaid is large, so it loads only when a diagram is drawn. */
async function draw(source: string, theme: 'dark' | 'default'): Promise<string> {
  const { default: mermaid } = await import('mermaid');
  // Labels come from scanned code. The strict level and plain SVG text keep markup in them harmless.
  mermaid.initialize({ startOnLoad: false, securityLevel: 'strict', theme, htmlLabels: false, maxEdges: 2000, maxTextSize: 200_000, fontFamily: 'Arial, sans-serif', flowchart: { htmlLabels: false, useMaxWidth: false } });
  return withFullArea((await mermaid.render(`architecture-${++counter}`, source)).svg);
}

export function ArchitecturePanel({ scan }: { scan: FullScan }) {
  const { theme } = useTheme();
  const diagram = useMemo(() => buildArchitecture(scan), [scan]);
  const source = diagram?.source;
  const [svg, setSvg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [fit, setFit] = useState(true);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (!source) return;
    let cancelled = false;
    setSvg(null);
    setError(null);
    draw(source, theme === 'dark' ? 'dark' : 'default').then((s) => { if (!cancelled) setSvg(s); }, (err) => { console.error(err); if (!cancelled) setError('The diagram could not be drawn. You can still copy or download its text.'); });
    return () => { cancelled = true; };
  }, [source, theme]);
  if (!diagram) return <Empty title="Nothing to draw">No API routes or Firestore collections were found in this project.</Empty>;

  const name = `${fileSafe(scan.summary.projectName)}-architecture`;
  const saveSvg = async () => {
    setBusy(true);
    setError(null);
    try {
      // Always light on white, so the file is readable in any document.
      const image = new DOMParser().parseFromString(await draw(diagram.source, 'default'), 'text/html').querySelector('svg')!;
      image.style.background = '#fff';
      const file = new XMLSerializer().serializeToString(image);
      download(file, `${name}.svg`, 'image/svg+xml');
    } catch (err) {
      console.error(err);
      setError('The image could not be made. Try again.');
    } finally {
      setBusy(false);
    }
  };
  return (
    <section className="panel" aria-label="Architecture">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-line p-4 sm:px-5">
        <div className="min-w-0 max-w-2xl flex-1 basis-64">
          <h2 className="text-base">Architecture</h2>
          <p className="mt-1 text-sm text-muted">{plural(diagram.routes, 'API route')}{diagram.grouped && ', grouped by module because there are many'}. {diagram.open ? `Red outlines mark ${diagram.open === 1 ? 'the route' : `the ${diagram.open} routes`} where no sign-in check was seen.` : 'Every route that needs sign-in has a check.'}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <CopyButton text={diagram.source} label="Copy Mermaid" />
          <button type="button" className="btn-secondary" onClick={() => download(diagram.source, `${name}.mmd`, 'text/plain')}><Download className="h-4 w-4" aria-hidden />.mmd</button>
          <button type="button" className="btn-secondary" disabled={busy} onClick={() => void saveSvg()}>{busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <Download className="h-4 w-4" aria-hidden />}.svg</button>
          {svg && <button type="button" className="btn-secondary" aria-pressed={!fit} onClick={() => setFit(!fit)}>{fit ? 'Full size' : 'Fit to width'}</button>}
        </div>
      </div>
      {error && <div className="p-4"><Notice tone="error">{error}</Notice></div>}
      {svg ? <div role="img" aria-label="Diagram from frontend modules through API endpoints and the sign-in check to the database. The Project coverage tab lists the same connections as a table." tabIndex={0}
        className={`max-h-[75vh] overflow-auto p-4 ${fit ? '[&>svg]:h-auto [&>svg]:max-w-full' : ''}`} dangerouslySetInnerHTML={{ __html: svg }} /> : !error && <Spinner label="Drawing" />}
      <details className="border-t border-line p-4 text-sm sm:px-5"><summary className="cursor-pointer font-medium">Mermaid text</summary>
        <pre tabIndex={0} aria-label="Mermaid text" className="mt-3 max-h-96 overflow-auto rounded-lg border border-line bg-canvas p-3 font-mono text-xs">{diagram.source}</pre></details>
    </section>
  );
}
