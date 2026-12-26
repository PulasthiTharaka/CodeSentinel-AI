import type { ProjectReport } from '../types.js';
import { lineFinder, maskComments } from '../utils/sourceText.js';
import type { SourceFile } from './fileFilter.js';
import { finding } from './rule.js';
import type { RawFinding } from './secretScanner.js';

/** Compares the collections that client code opens with the paths that firestore.rules allows. */
interface RulePath { segments: string[]; line: number; allows: boolean }

/** Full path of every match block, following the nesting of the braces. */
export function rulePaths(file: SourceFile): RulePath[] {
  const code = maskComments(file.path, file.content);
  const lineOf = lineFinder(code);
  const found: RulePath[] = [];
  const stack: (RulePath | null)[] = [];
  for (const m of code.matchAll(/\bmatch\s+(\/[^\s]+)\s*\{|\{|\}|\ballow\s/g)) {
    if (m[1]) {
      const parent = stack.findLast((s) => s !== null)?.segments ?? [];
      const own = m[1].split('/').filter(Boolean);
      const isRoot = own[0] === 'databases';
      const rule = { segments: isRoot ? [] : [...parent, ...own], line: lineOf(m.index), allows: false };
      stack.push(rule);
      if (!isRoot) found.push(rule);
    } else if (m[0] === '{') stack.push(null);
    else if (m[0] === '}') stack.pop();
    else { const at = stack.findLast((s) => s !== null); if (at) at.allows = true; }
  }
  return found.filter((r) => r.allows);
}

interface Use { segments: string[]; file: string; line: number; group: boolean }
const NAME = /^(["'`])([\w/-]+)\1$/;

export function collectionUses(files: SourceFile[]): Use[] {
  const uses: Use[] = [];
  for (const f of files) {
    if (!/\.(?:[cm]?[jt]sx?|vue|svelte)$/.test(f.path) || /\.(?:test|spec)\.|(?:^|\/)(?:tests?|functions|__tests__)\//.test(f.path)) continue;
    // The Admin SDK is not subject to the rules.
    if (!/firestore/i.test(f.content) || /firebase-admin|@google-cloud\/firestore/.test(f.content)) continue;
    const code = maskComments(f.path, f.content);
    const lineOf = lineFinder(code);
    const add = (segments: string[], index: number, group = false) => uses.push({ segments, file: f.path, line: lineOf(index), group });
    for (const m of code.matchAll(/(?<![.\w])(collection|doc|collectionGroup)\(\s*([^()\n]{1,200})\)/g)) {
      const [first, ...rest] = m[2]!.split(',').map((s) => s.trim());
      if (m[1] === 'collectionGroup') { const n = rest[0]?.match(NAME)?.[2]; if (n) add([n], m.index, true); continue; }
      // doc(collection(...)) and doc(ref, id) are covered by the inner call.
      if (!first || !rest.length || !NAME.test(rest[0]!)) continue;
      const segments = rest.flatMap((s) => s.match(NAME)?.[2]!.split('/').filter(Boolean) ?? ['*']);
      add(m[1] === 'doc' && segments.length % 2 === 0 ? segments.slice(0, -1) : segments, m.index);
    }
    // db.collection('users').doc(uid).collection('orders')
    for (const m of code.matchAll(/\.collection\(\s*["'`]([\w-]+)["'`]\s*\)((?:\s*\.doc\([^()\n]*\)\s*\.collection\(\s*["'`][\w-]+["'`]\s*\))*)/g)) {
      add([m[1]!, ...[...m[2]!.matchAll(/\.collection\(\s*["'`]([\w-]+)["'`]/g)].flatMap((n) => ['*', n[1]!])], m.index);
    }
  }
  return uses;
}

function covers(rule: string[], use: Use): boolean {
  if (use.group) return rule.some((s) => /=\*\*\}/.test(s)) || rule.at(-2) === use.segments[0];
  const wanted = [...use.segments, '*'];
  for (const [i, r] of rule.entries()) {
    if (/=\*\*\}/.test(r)) return i <= wanted.length;
    const w = wanted[i];
    if (w === undefined) return false;
    if (!r.startsWith('{') && w !== '*' && r !== w) return false;
  }
  return rule.length === wanted.length;
}

const plain = (s: string) => s.toLowerCase().replace(/[-_]/g, '').replace(/s$/, '');

export function firestoreMismatches(files: SourceFile[]): { findings: RawFinding[]; collections: ProjectReport['links']['collections'] } {
  const ruleFiles = files.filter((f) => f.path.endsWith('.rules') && /cloud\.firestore/.test(f.content));
  const uses = collectionUses(files);
  const rules = ruleFiles.flatMap((f) => rulePaths(f).map((r) => ({ ...r, file: f.path })));
  const byName = new Map<string, Use[]>();
  for (const u of uses) byName.set(u.segments.join('/'), [...(byName.get(u.segments.join('/')) ?? []), u]);
  const collections = [...byName].map(([name, list]) => ({ name, files: new Set(list.map((u) => u.file)).size, rules: rules.some((r) => covers(r.segments, list[0]!)), modules: [...new Set(list.map((u) => u.file))] })).slice(0, 100);
  if (!ruleFiles.length || !uses.length) return { findings: [], collections: ruleFiles.length ? collections : collections.map((c) => ({ ...c, rules: false })) };

  const findings: RawFinding[] = [];
  const names = [...new Set(rules.map((r) => r.segments.filter((s) => !s.startsWith('{')).at(-1)).filter((s): s is string => Boolean(s)))];
  const wrongNames = new Set<string>();
  for (const c of collections) {
    if (c.rules) continue;
    const list = byName.get(c.name)!;
    const last = c.name.split('/').at(-1)!;
    const near = names.find((n) => n !== last && plain(n) === plain(last));
    if (near) wrongNames.add(near);
    findings.push({ ...finding({
      title: `No Firestore rule covers the collection "${c.name}"`, severity: 'High', category: 'Logic/Edge Cases', cwe: near ? null : 'CWE-1220', confidence: 86,
      explanation: `The app opens this collection, but ${ruleFiles[0]!.path} has no matching rule, so every request is refused.${near ? ` The rules use the name "${near}" instead.` : ''} The usual quick fix, opening the whole database, exposes all data.`,
      recommendation: near ? `Use one name, "${last}" or "${near}", in both places.` : 'Add a rule for exactly this path that checks sign-in and the owner.',
      example: `match /${last}/{id} {\n  allow read, update, delete: if request.auth != null && request.auth.uid == resource.data.userId;\n  allow create: if request.auth != null && request.auth.uid == request.resource.data.userId;\n}`,
    }, list[0]!.file, list[0]!.line), source: 'cross-file' });
  }
  for (const r of rules) {
    if (r.segments.some((s) => /=\*\*\}/.test(s)) || uses.some((u) => covers(r.segments, u) || u.segments.includes('*') && r.segments.length > 2)) continue;
    const name = r.segments.filter((s) => !s.startsWith('{')).join('/');
    if (!name || wrongNames.has(name.split('/').at(-1)!)) continue;
    findings.push({ ...finding({
      title: `Firestore rule for "${name}" matches nothing the app uses`, severity: 'Info', category: 'AI-Generated Smells', cwe: null, confidence: 60,
      explanation: 'No client code opens this path. A rule that nobody uses still grants access to whoever finds it.',
      recommendation: 'Remove the rule, unless another app uses this collection.',
    }, r.file, r.line), source: 'cross-file' });
  }
  return { findings: findings.slice(0, 60), collections };
}
