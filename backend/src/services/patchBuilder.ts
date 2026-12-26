import path from 'node:path';
import type { Finding, QualityIssue } from '../types.js';
import { closing } from '../utils/sourceText.js';
import { isAuditable, type SourceFile } from './fileFilter.js';
import { redactSecrets } from './secretScanner.js';

/** Turns fixes that need no judgment into a patch for "git apply". Everything else is left to a person. */
interface Edit { line: number; remove: number; insert: string[] }
export interface FilePatch { file: SourceFile; edits: Edit[]; created?: boolean }

const SAFE = new Set(['TLS certificate checks disabled', 'Debug mode turned on', 'Sensitive value written to the log', 'Cookie readable by scripts or sent without HTTPS']);
const CONTEXT = 3;

/** One file in unified format. Returns null when a secret would have to be printed. */
export function fileDiff({ file, edits, created }: FilePatch): string | null {
  const ending = file.crlf ? '\r' : '';
  if (created) {
    const lines = edits.flatMap((e) => e.insert);
    return [`diff --git a/${file.path} b/${file.path}`, 'new file mode 100644', '--- /dev/null', `+++ b/${file.path}`, `@@ -0,0 +1,${lines.length} @@`, ...lines.map((l) => `+${l}`)].join('\n') + '\n';
  }
  const lines = file.content.split('\n');
  const noNewline = lines.at(-1) !== '';
  if (!noNewline) lines.pop();
  const shown = redactSecrets(file).content.split('\n');
  const secret = (i: number) => lines[i] !== shown[i];
  const sorted = [...edits].sort((a, b) => a.line - b.line).filter((e) => { for (let i = 0; i < e.remove; i++) if (secret(e.line - 1 + i)) return false; return true; });
  const groups: Edit[][] = [];
  for (const e of sorted) {
    const last = groups.at(-1)?.at(-1);
    if (last && e.line < last.line + Math.max(1, last.remove)) continue;
    if (last && e.line - (last.line + last.remove) <= CONTEXT * 2) groups.at(-1)!.push(e);
    else groups.push([e]);
  }
  const hunks: string[] = [];
  let shift = 0;
  for (const group of groups) {
    let from = group[0]!.line - 1;
    while (from > 0 && group[0]!.line - 1 - from < CONTEXT && !secret(from - 1)) from--;
    const tail = group.at(-1)!;
    let to = tail.line - 1 + tail.remove;
    for (let n = 0; n < CONTEXT && to < lines.length && !secret(to); n++) to++;
    // Two changes with a secret between them cannot share a hunk.
    if (lines.slice(from, to).some((_l, i) => secret(from + i))) continue;
    const body: string[] = [];
    let removed = 0;
    let added = 0;
    const last = (i: number) => (noNewline && i === lines.length - 1 ? ['\\ No newline at end of file'] : []);
    const queue = [...group];
    for (let i = from; ;) {
      const e = queue[0];
      if (e && e.line - 1 === i) {
        queue.shift();
        for (let r = 0; r < e.remove; r++) body.push(`-${lines[i + r]}${noNewline && i + r === lines.length - 1 ? '' : ending}`, ...last(i + r));
        for (const text of e.insert) body.push(`+${text}${ending}`);
        removed += e.remove;
        added += e.insert.length;
        i += e.remove;
        // The new last line has no line break either, as before.
        if (e.remove && e.insert.length && last(i - 1).length) body.push(body.pop()!.replace(/\r$/, ''), ...last(i - 1));
        continue;
      }
      if (i >= to) break;
      body.push(` ${lines[i]}${noNewline && i === lines.length - 1 ? '' : ending}`, ...last(i));
      i++;
    }
    const context = body.filter((l) => l.startsWith(' ')).length;
    const oldStart = removed + context ? from + 1 : from;
    hunks.push(`@@ -${oldStart},${removed + context} +${from + 1 + shift},${added + context} @@`, ...body);
    shift += added - removed;
  }
  return hunks.length ? [`diff --git a/${file.path} b/${file.path}`, `--- a/${file.path}`, `+++ b/${file.path}`, ...hunks].join('\n') + '\n' : null;
}

/** Removing a line is only safe when it is a statement of its own. */
function standsAlone(lines: string[], at: number): boolean {
  const text = lines[at] ?? '';
  const open = text.indexOf('(');
  const end = closing(text, open);
  if (!/^\s*console\.\w+\(/.test(text) || end < 0 || !/^\s*;?\s*$/.test(text.slice(end + 1))) return false;
  const before = lines.slice(0, at).findLast((l) => l.trim() !== '')?.trim() ?? '';
  return !/(?:=>|\belse|\bdo|[,(&|?:=+])$/.test(before) && !/^(?:\}?\s*(?:else\s+)?if|for|while)\b.*\)$/.test(before);
}

export function buildPatch(files: SourceFile[], findings: Finding[], hygiene: QualityIssue[], wholeProject: boolean): string | null {
  const byPath = new Map(files.map((f) => [f.path, f]));
  const patches = new Map<string, FilePatch>();
  const notes: string[] = [];
  const edit = (file: SourceFile, e: Edit, note: string) => {
    const p = patches.get(file.path) ?? { file, edits: [] };
    p.edits.push(e);
    patches.set(file.path, p);
    notes.push(`${file.path}:${e.line} ${note}`);
  };

  for (const f of findings) {
    if (f.source !== 'patterns' || !f.fix || !SAFE.has(f.title) || f.likelyFalsePositive) continue;
    const file = byPath.get(f.file);
    const lines = file?.content.split('\n') ?? [];
    if (!file || lines[f.fix.startLine - 1] !== f.fix.before) continue;
    if (f.fix.after === '') { if (standsAlone(lines, f.fix.startLine - 1)) edit(file, { line: f.fix.startLine, remove: 1, insert: [] }, 'Remove a log line that prints a secret'); }
    else edit(file, { line: f.fix.startLine, remove: 1, insert: [f.fix.after] }, f.title);
  }
  for (const i of hygiene) {
    const file = byPath.get(i.file);
    const text = file?.content.split('\n')[i.line - 1];
    if (!file || !text || i.rule !== 'Source maps are published') continue;
    const after = text.replace(/\b(sourcemap|productionBrowserSourceMaps)(\s*:\s*)true\b/i, '$1$2false');
    if (after !== text) edit(file, { line: i.line, remove: 1, insert: [after] }, 'Turn off public source maps');
  }

  if (wholeProject) {
    const wants = hygiene.find((i) => i.rule === 'No .gitignore file' || i.rule === '.gitignore does not list .env');
    const rules = ['# Secrets', '.env', '.env.*', '!.env.example'];
    if (wants?.rule === 'No .gitignore file') {
      patches.set('.gitignore', { file: { path: '.gitignore', content: '' }, edits: [{ line: 1, remove: 0, insert: [...rules, '', 'node_modules/', 'dist/'] }], created: true });
      notes.push('.gitignore New file, so that .env files are not committed');
    } else if (wants) {
      const file = byPath.get(wants.file)!;
      const lines = file.content.split('\n');
      const complete = file.content === '' || lines.at(-1) === '';
      // An unfinished last line has to be written again with a line break.
      if (complete) edit(file, { line: lines.length, remove: 0, insert: rules }, 'Keep .env files out of git');
      else edit(file, { line: 1, remove: 0, insert: rules }, 'Keep .env files out of git');
    }
    const code = files.filter((f) => isAuditable(f) && /\.[cm]?[jt]s$/.test(f.path));
    if (!code.some((f) => /\bhelmet\b|X-Content-Type-Options/i.test(f.content))) {
      for (const f of code) {
        if (/(?:^|\/)(?:tests?|__tests__|examples?)\//.test(f.path)) continue;
        const lines = f.content.split('\n');
        const at = lines.findIndex((l) => /^\s*(?:export\s+)?(?:const|let|var)\s+[\w$]+(?:\s*:\s*[\w.]+)?\s*=\s*express\(\)\s*;?\s*$/.test(l));
        if (at < 0) continue;
        const [, pad, app] = /^(\s*)(?:export\s+)?(?:const|let|var)\s+([\w$]+)/.exec(lines[at]!)!;
        edit(f, { line: at + 2, remove: 0, insert: [
          `${app}.disable('x-powered-by');`, `${app}.use((_req, res, next) => {`, "  res.setHeader('X-Content-Type-Options', 'nosniff');", "  res.setHeader('X-Frame-Options', 'SAMEORIGIN');", "  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');", '  next();', '});',
        ].map((l) => pad + l) }, 'Send basic security headers');
      }
    }
  }

  const parts = [...patches.values()].sort((a, b) => a.file.path.localeCompare(b.file.path)).filter((p) => !/\s/.test(p.file.path) && !path.posix.isAbsolute(p.file.path)).map((p) => ({ path: p.file.path, text: fileDiff(p) })).filter((p) => p.text !== null);
  if (!parts.length) return null;
  const kept = notes.filter((n) => parts.some((p) => n.startsWith(`${p.path}:`) || n.startsWith(`${p.path} `)));
  return [
    'Safe fixes by CodeSentinel AI. Read them, then run in the project folder:', '  git apply --check codesentinel-fixes.patch', '  git apply codesentinel-fixes.patch', '',
    ...kept.map((n) => `* ${n}`), '', '',
  ].join('\n') + parts.map((p) => p.text).join('');
}
