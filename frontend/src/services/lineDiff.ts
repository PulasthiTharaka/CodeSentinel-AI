import { diffLines } from 'diff';

export interface DiffCell { line: number | null; text: string; kind: 'same' | 'removed' | 'added' | 'blank' }
export interface DiffRow { left: DiffCell; right: DiffCell }

const lines = (s: string) => s.replace(/\n$/, '').split('\n');

/** Pair removed and added lines so both versions read side by side. */
export function sideBySide(before: string, after: string, startLine: number): DiffRow[] {
  const rows: DiffRow[] = [];
  let l = startLine;
  let r = startLine;
  let removed: string[] = [];
  let added: string[] = [];
  const blank: DiffCell = { line: null, text: '', kind: 'blank' };
  const flush = () => {
    for (let i = 0; i < Math.max(removed.length, added.length); i++) {
      rows.push({
        left: removed[i] !== undefined ? { line: l++, text: removed[i]!, kind: 'removed' } : blank,
        right: added[i] !== undefined ? { line: r++, text: added[i]!, kind: 'added' } : blank,
      });
    }
    removed = [];
    added = [];
  };
  for (const part of diffLines(`${before}\n`, `${after}\n`)) {
    if (part.removed) removed.push(...lines(part.value));
    else if (part.added) added.push(...lines(part.value));
    else {
      flush();
      for (const text of lines(part.value)) rows.push({ left: { line: l++, text, kind: 'same' }, right: { line: r++, text, kind: 'same' } });
    }
  }
  flush();
  return rows;
}
