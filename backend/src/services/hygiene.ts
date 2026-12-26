import path from 'node:path';
import type { HygieneReport, QualityIssue } from '../types.js';
import { lineFinder, maskComments, maskStrings } from '../utils/sourceText.js';
import { typeEscapes } from './moreRules.js';
import { isAuditable, isEnvFile, type SourceFile } from './fileFilter.js';

const JS = /\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/i;
const BRACES = /\.(?:[cm]?[jt]sx?|vue|svelte|astro|php|java|cs|go|kt)$/i;
const TEST_FILE = /(?:^|\/)(?:tests?|__tests__|e2e|cypress|spec)\/.*\.\w+$|\.(?:test|spec|cy)\.\w+$|(?:^|\/)test_\w+\.py$|_test\.(?:go|py)$/i;
const LONG_FILE = 500;
const DEEP = 6;
/** Consecutive equal lines that count as a copy. */
const BLOCK = 8;
const MAX_ISSUES = 200;

type Report = (issue: QualityIssue) => void;

function nesting(bare: string): { depth: number; index: number } {
  const stack: boolean[] = [];
  let parens = 0;
  let statement = 0;
  let depth = 0;
  let deepest = { depth: 0, index: 0 };
  for (let i = 0; i < bare.length; i++) {
    const c = bare[i];
    if (c === '(') parens++;
    else if (c === ')') parens = Math.max(0, parens - 1);
    else if (c === ';' && parens === 0) statement = i + 1;
    else if (c === '{') {
      const before = bare.slice(Math.max(statement, i - 200), i);
      const counts = /=>\s*$|\bfunction\b[^{}]*$|\b(?:if|else|for|while|switch|try|catch|do)\b[^{}]*$/.test(before);
      stack.push(counts);
      if (counts && ++depth > deepest.depth) deepest = { depth, index: i };
      statement = i + 1;
    } else if (c === '}') {
      if (stack.pop()) depth--;
      statement = i + 1;
    }
  }
  return deepest;
}

/** Same run of lines in two places. Each copy is reported once, with its full length. */
function duplicates(files: { path: string; content: string }[], report: Report): number {
  const seen = new Map<string, { file: string; line: number }>();
  const counted = new Set<string>();
  let blocks = 0;
  for (const file of files) {
    const lines = file.content.split('\n').map((text, i) => ({ text: text.trim(), line: i + 1 }))
      .filter((l) => l.text.length > 3 && !/^(?:import|export \{|from|\/\/|\*|#)/.test(l.text));
    let skipTo = 0;
    for (let i = 0; i + BLOCK <= lines.length; i++) {
      const slice = lines.slice(i, i + BLOCK);
      const key = slice.map((l) => l.text).join('\n');
      if (key.length < 160) continue;
      const first = seen.get(key);
      if (!first) { seen.set(key, { file: file.path, line: slice[0]!.line }); continue; }
      for (const l of slice) counted.add(`${file.path}:${l.line}`);
      if (i < skipTo) { skipTo = i + BLOCK; continue; }
      if (first.file === file.path && slice[0]!.line - first.line < BLOCK) continue;
      skipTo = i + BLOCK;
      blocks++;
      report({ rule: 'Copied code', severity: 'Low', file: file.path, line: slice[0]!.line, detail: `At least ${BLOCK} lines match ${first.file}:${first.line}.`,
        recommendation: 'Move the shared part into one function, so a fix does not have to be made twice.', reference: 'Maintainability' });
    }
  }
  return blocks;
}

function unusedExports(files: { path: string; content: string }[], report: Report): number {
  const usedIn = new Map<string, number>();
  for (const f of files) for (const word of new Set(f.content.match(/[A-Za-z_$][\w$]*/g))) usedIn.set(word, (usedIn.get(word) ?? 0) + 1);
  let count = 0;
  for (const f of files) {
    // Frameworks and tools load these by name, and index files are a public surface.
    if (!JS.test(f.path) || TEST_FILE.test(f.path) || /(?:^|\/)(?:index|main|middleware|instrumentation)\.\w+$|\.config\.|\.d\.ts$|\.stories\.|(?:^|\/)(?:app|pages|routes|api|functions)\/|(?:^|\/)(?:seed|migrations?)\b/i.test(f.path)) continue;
    const lineOf = lineFinder(f.content);
    for (const m of f.content.matchAll(/^export\s+(?:declare\s+)?(?:async\s+)?(?:const|let|function\*?|class|enum)\s+([A-Za-z_$][\w$]*)/gm)) {
      if ((usedIn.get(m[1]!) ?? 0) > 1) continue;
      count++;
      const internal = f.content.split(new RegExp(`(?<![\\w$])${m[1]!.replace(/\$/g, '\\$&')}(?![\\w$])`)).length > 2;
      report({ rule: 'Unused export', severity: internal ? 'Info' : 'Low', file: f.path, line: lineOf(m.index), detail: `No other file mentions ${m[1]}.${internal ? ' It is used only inside this file.' : ''}`,
        recommendation: internal ? 'Remove the word export.' : 'Delete it if nothing outside this project uses it.', reference: 'Maintainability' });
    }
  }
  return count;
}

function configuration(files: SourceFile[], report: Report): void {
  const add = (rule: string, severity: QualityIssue['severity'], file: string, line: number, detail: string, recommendation: string) => report({ rule, severity, file, line, detail, recommendation, reference: 'Configuration' });
  const manifest = files.find((f) => path.posix.basename(f.path) === 'package.json');
  const ignores = files.filter((f) => path.posix.basename(f.path) === '.gitignore');
  const realEnv = files.filter((f) => isEnvFile(f.path) && !/example|sample|template|dist$/i.test(f.path));
  if (manifest || ignores.length) {
    const covered = ignores.some((f) => f.content.split('\n').some((l) => /^\/?(?:\*\*\/)?(?:\*?\.env(?:\*|\.\*|\.local|\.\*\.local)?)\s*$/.test(l.trim())));
    if (!ignores.length) add('No .gitignore file', 'Medium', '.gitignore', 1, 'Without it, .env files, node_modules and build output are easily committed.', 'Add a .gitignore that lists at least .env, node_modules and dist.');
    else if (!covered) add('.gitignore does not list .env', 'High', ignores[0]!.path, 1, 'A file with real passwords and keys could be committed by accident.', 'Add a line with .env, and another with .env.*.local.');
  }
  for (const f of realEnv.slice(0, 5)) add('Environment file is part of the project', 'Medium', f.path, 1, 'The upload contains an .env file. If it is also in git, its values are exposed to everyone with access.', 'Check with git ls-files. If it is listed, remove it from git and replace every secret in it.');

  for (const f of files) {
    if (!/(?:^|\/)tsconfig(?:\.[\w-]+)*\.json$/.test(f.path)) continue;
    const lineOf = lineFinder(f.content);
    const off = /"strict"\s*:\s*false/.exec(f.content);
    if (off) add('TypeScript strict mode is off', 'Medium', f.path, lineOf(off.index), 'Missing values and wrong types are not reported, so they appear as crashes for users.', 'Set "strict": true, and fix the errors folder by folder if there are many.');
    else if (/(?:^|\/)tsconfig\.json$/.test(f.path) && /"compilerOptions"/.test(f.content) && !/"(?:strict|extends|references)"\s*:/.test(f.content)) add('TypeScript strict mode is off', 'Medium', f.path, 1, 'The file does not set "strict", and it is off by default before TypeScript 6.', 'Add "strict": true to compilerOptions.');
    for (const m of f.content.matchAll(/"(noImplicitAny|strictNullChecks|strictFunctionTypes)"\s*:\s*false/g)) add('TypeScript check turned off', 'Medium', f.path, lineOf(m.index), `${m[1]} is off, which hides a whole group of mistakes.`, 'Remove the line, so that strict mode decides.');
  }

  for (const f of files) {
    const base = path.posix.basename(f.path);
    const config = /\.config\.[cm]?[jt]s$|^(?:angular|vue)\.config|^angular\.json$/.test(base);
    if (!config && !isEnvFile(f.path) && !/^dockerfile|^docker-compose|^\.?compose/i.test(base) && !/^settings\.py$/.test(base)) continue;
    const lineOf = lineFinder(f.content);
    const code = maskComments(f.path, f.content);
    const each = (re: RegExp, fn: (line: number) => void) => { const m = re.exec(code); if (m) fn(lineOf(m.index)); };
    if (config) {
      each(/\bsourcemap\s*:\s*(?:true|["']inline["'])|\bproductionBrowserSourceMaps\s*:\s*true|\bdevtool\s*:\s*["'](?!hidden|nosources|eval)[\w-]*source-map["']/i, (line) =>
        add('Source maps are published', 'Medium', f.path, line, 'Visitors can read the original source code of the site in their browser.', 'Turn source maps off for production, or use "hidden" and upload them only to your error tracker.'));
      each(/\bminify\s*:\s*false/, (line) => add('Production code is not minified', 'Low', f.path, line, 'Pages download more than they need.', 'Remove minify: false.'));
      each(/\bignore(?:BuildErrors|DuringBuilds)\s*:\s*true/, (line) => add('Build ignores errors', 'Medium', f.path, line, 'Type or lint errors are hidden, so broken code can be released.', 'Remove the setting and fix the errors it hides.'));
    }
    if (/^dockerfile|compose|\.env(?:\.prod\w*)?$/i.test(base)) {
      each(/^\s*(?:ENV\s+)?(?:-\s*)?NODE_ENV\s*[=:\s]\s*["']?development\b/im, (line) => add('Runs in development mode', 'Medium', f.path, line, 'Development mode is slower and shows detailed errors to visitors.', 'Set NODE_ENV=production where the app is deployed.'));
      each(/^\s*(?:ENV\s+)?(?:-\s*)?(?:APP_)?DEBUG\s*[=:\s]\s*["']?(?:true|1|\*)/im, (line) => add('Debug flag is on', 'Medium', f.path, line, 'Debug output can show settings, queries and personal data.', 'Turn the flag off outside development.'));
    }
  }
}

export async function checkHygiene(files: SourceFile[], options: { wholeProject: boolean }, signal?: AbortSignal): Promise<HygieneReport> {
  const issues: QualityIssue[] = [];
  const perRule = new Map<string, number>();
  let total = 0;
  const report: Report = (issue) => {
    total++;
    const n = (perRule.get(issue.rule) ?? 0) + 1;
    perRule.set(issue.rule, n);
    if (n <= 40) issues.push(issue);
  };
  const pause = async () => { await new Promise((r) => setImmediate(r)); if (signal?.aborted) throw new Error('aborted'); };

  const isTest = (f: SourceFile) => TEST_FILE.test(f.path) && /\.(?:[cm]?[jt]sx?|py|php|java|cs|go|rb|kt)$/i.test(f.path);
  const tests = files.filter(isTest);
  const code = files.filter((f) => isAuditable(f) && !isTest(f)).map((f) => ({ path: f.path, content: maskComments(f.path, f.content) }));
  let codeLines = 0;
  let longest = { file: '', lines: 0 };
  let oversized = 0;
  let deep = 0;
  let debugLines = 0;
  let anyTypes = 0;
  let suppressions = 0;
  for (const [i, f] of code.entries()) {
    if (i % 20 === 19) await pause();
    const all = f.content.split('\n').length;
    codeLines += f.content.split('\n').filter((l) => l.trim()).length;
    if (all > longest.lines) longest = { file: f.path, lines: all };
    if (all > LONG_FILE && !/\.(?:sql|html?)$|(?:^|\/)(?:data|locales?|i18n|generated)\//i.test(f.path)) {
      oversized++;
      report({ rule: 'File is very long', severity: all > LONG_FILE * 2 ? 'Medium' : 'Low', file: f.path, line: 1, detail: `${all.toLocaleString('en')} lines. The guide value is ${LONG_FILE}.`, recommendation: 'Split it by responsibility. Long files are harder to review, and AI tools make more mistakes in them.', reference: 'Maintainability' });
    }
    if (BRACES.test(f.path) && f.content.length < 1_000_000) {
      const lineOf = lineFinder(f.content);
      const bare = maskStrings(f.content);
      const { depth, index } = nesting(bare);
      if (depth >= DEEP) {
        deep++;
        report({ rule: 'Deeply nested code', severity: 'Low', file: f.path, line: lineOf(index), detail: `Functions and conditions are nested ${depth} levels deep.`, recommendation: 'Return early for special cases, and move inner blocks into named functions.', reference: 'Maintainability' });
      }
      if (JS.test(f.path)) {
        for (const m of [...bare.matchAll(/(?<![\w$.])debugger\s*(?=;|\n|\})/g)].slice(0, 5)) report({ rule: 'Debugger statement left in', severity: 'Medium', file: f.path, line: lineOf(m.index), detail: 'The page stops here when developer tools are open.', recommendation: 'Remove it.', reference: 'Configuration' });
        if (!/(?:^|\/)(?:scripts?|bin|cli)\//.test(f.path)) debugLines += (bare.match(/\bconsole\.(?:log|debug)\(/g) ?? []).length;
      }
    }
  }
  for (const [i, f] of files.entries()) {
    if (!JS.test(f.path) || !isAuditable(f) || isTest(f)) continue;
    if (i % 40 === 39) await pause();
    const t = typeEscapes(f);
    anyTypes += t.anyTypes;
    suppressions += t.suppressions;
    if (t.anyTypes >= 5) report({ rule: 'Heavy use of any', severity: 'Low', file: f.path, line: 1, detail: `The type any appears ${t.anyTypes} times, so TypeScript checks little here.`, recommendation: 'Describe the real shape, or use unknown and check it.', reference: 'Type safety' });
    for (const line of t.nocheck.slice(0, 2)) report({ rule: 'Checks turned off for a whole file', severity: 'Medium', file: f.path, line, detail: 'Mistakes anywhere in this file are not reported.', recommendation: 'Remove the comment and fix what appears.', reference: 'Type safety' });
    for (const line of t.ignores.slice(0, 5)) report({ rule: 'Type error hidden with @ts-ignore', severity: 'Low', file: f.path, line, detail: 'The error is still there, and the comment stays even after it is fixed.', recommendation: 'Fix the type, or use @ts-expect-error with a reason.', reference: 'Type safety' });
  }
  await pause();
  const duplicateBlocks = duplicates(code.filter((f) => !/\.(?:rules|graphql|gql|prisma)$/i.test(f.path)), report);
  await pause();
  // A name that appears only in a comment is not a use, so masked text is right here too.
  const exportsUnused = options.wholeProject ? unusedExports([...code, ...files.filter((f) => isTest(f) || /package\.json$|\.html?$/.test(f.path))], report) : 0;
  if (options.wholeProject) configuration(files, report);
  if (debugLines > 10) report({ rule: 'Many console.log calls', severity: 'Low', file: longest.file, line: 1, detail: `${debugLines} calls across the project.`, recommendation: 'Remove them, or use a logger with levels.', reference: 'Configuration' });

  let testCommand = false;
  for (const f of files) {
    if (!/(?:^|\/)package\.json$/.test(f.path)) continue;
    try {
      const script = (JSON.parse(f.content) as { scripts?: { test?: string } }).scripts?.test;
      testCommand ||= typeof script === 'string' && !/no test specified/.test(script);
    } catch { /* Reported by the dependency audit. */ }
  }
  const order = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
  issues.sort((a, b) => order[a.severity] - order[b.severity]);
  return {
    metrics: { codeFiles: code.length, codeLines, longestFile: longest.file, longestFileLines: longest.lines, oversizedFiles: oversized, deeplyNestedFiles: deep, duplicateBlocks, unusedExports: exportsUnused, consoleLogs: debugLines, testFiles: tests.length, testCommand, anyTypes, suppressions },
    totalIssues: total, issues: issues.slice(0, MAX_ISSUES),
  };
}
