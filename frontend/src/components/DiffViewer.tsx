import { useMemo } from 'react';
import { sideBySide, type DiffCell } from '../services/lineDiff';
import type { CodeFix } from '../types';
import { CopyButton } from './CopyButton';

const CLS: Record<DiffCell['kind'], string> = { same: '', removed: 'bg-critical/15', added: 'bg-good/15', blank: 'bg-raised/50' };
const MARK: Record<DiffCell['kind'], string> = { same: ' ', removed: '-', added: '+', blank: ' ' };

function Side({ title, cells, copy }: { title: string; cells: DiffCell[]; copy?: string }) {
  return (
    <div className="min-w-0">
      <div className="flex min-h-10 items-center justify-between border-b border-line bg-raised/60 px-3 text-xs font-medium text-muted">
        {title}{copy !== undefined && <CopyButton text={copy} label="Copy fix" small />}
      </div>
      <div className="overflow-x-auto" tabIndex={0} role="group" aria-label={`${title} code`}>
        <pre className="w-max min-w-full py-2 font-mono text-[12.5px] leading-5">
          {cells.map((c, i) => (
            <div key={i} className={`flex h-5 pr-4 ${CLS[c.kind]}`}>
              <span className="w-10 shrink-0 select-none pr-2 text-right text-muted">{c.line ?? ''}</span>
              <span className="w-4 shrink-0 select-none text-muted" aria-hidden>{MARK[c.kind]}</span>
              <code>{c.text}</code>
            </div>
          ))}
        </pre>
      </div>
    </div>
  );
}

export function DiffViewer({ fix }: { fix: CodeFix }) {
  const rows = useMemo(() => sideBySide(fix.before, fix.after, fix.startLine), [fix]);
  return (
    <div className="grid overflow-hidden rounded-md border border-line bg-canvas max-md:divide-y md:grid-cols-2 md:divide-x divide-line">
      <Side title="Before" cells={rows.map((r) => r.left)} />
      <Side title="After" cells={rows.map((r) => r.right)} copy={fix.after} />
    </div>
  );
}
