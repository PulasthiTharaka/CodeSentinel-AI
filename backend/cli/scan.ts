import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { SEVERITIES, type Finding, type ScanResult } from '../src/types.js';

/** Scans a folder without the web app. Exit codes: 0 fine, 1 findings at or above the limit, 2 the scan could not run. */
const HELP = `Usage: npm run scan -- <folder> [options]

  --out <folder>         Where the reports go (default: codesentinel-reports in the current folder)
  --name <name>          Project name in the reports (default: name of the folder)
  --fail-on <severity>   critical, high, medium, low or never (default: critical)
  --baseline <file>      codesentinel.json of an earlier scan. Only new findings then count for --fail-on.
  --live-url <address>   Also check a running copy of the app with read-only requests
  --i-may-test-it        Confirms that you may test a --live-url that is not on this computer
  --ai                   Also use the AI provider set up in backend/.env. Sends code to that provider.
  --help                 Show this text

Exit codes: 0 no finding reaches the limit, 1 at least one does, 2 the scan could not run.`;

class UsageError extends Error {}
const say = (text: string) => process.stdout.write(`${text}\n`);

/** Color only for people: not in files, pipes or when NO_COLOR is set. */
const color = process.stdout.isTTY && !process.env.NO_COLOR;
const TONE: Record<Finding['severity'], number> = { Critical: 31, High: 33, Medium: 36, Low: 34, Info: 90 };
const paint = (text: string, severity: Finding['severity']) => (color ? `\u001b[${TONE[severity]}m${text}\u001b[0m` : text);
/** Names in scanned code must not be able to control the terminal. */
const plain = (text: string, max: number) => { const t = text.replace(/[\u0000-\u001f\u007f-\u009f]/g, ' '); return t.length > max ? `${t.slice(0, max - 3)}...` : t; };

function table(rows: [Finding['severity'] | null, ...string[]][]): string {
  const widths = rows[0]!.slice(1).map((_c, i) => Math.max(...rows.map((r) => r[i + 1]!.length)));
  return rows.map(([severity, ...cells]) => { const line = `  ${cells.map((c, i) => c.padEnd(widths[i]!)).join('  ')}`.trimEnd(); return severity ? paint(line, severity) : line; }).join('\n');
}

async function main(): Promise<number> {
  let args;
  try {
    args = parseArgs({ allowPositionals: true, options: {
      out: { type: 'string' }, name: { type: 'string' }, 'fail-on': { type: 'string', default: 'critical' }, baseline: { type: 'string' },
      'live-url': { type: 'string' }, 'i-may-test-it': { type: 'boolean', default: false }, ai: { type: 'boolean', default: false }, help: { type: 'boolean', default: false },
    } });
  } catch (err) { throw new UsageError((err as Error).message); }
  const { values: o, positionals } = args;
  if (o.help) { say(HELP); return 0; }
  if (positionals.length !== 1) throw new UsageError(positionals.length ? 'Give one folder. Put quotes around a path with spaces.' : 'Which folder should be scanned?');
  const limit = o['fail-on'].toLowerCase();
  const failOn = SEVERITIES.find((s) => s.toLowerCase() === limit && s !== 'Info');
  if (!failOn && limit !== 'never') throw new UsageError('--fail-on takes critical, high, medium, low or never.');

  // npm changes the working folder to the one of its package.json, and keeps the original here.
  const from = process.env.INIT_CWD ?? process.cwd();
  // The settings are read from backend/.env, wherever the command was started.
  process.chdir(fileURLToPath(new URL('..', import.meta.url)));
  const folder = path.resolve(from, positionals[0]!);
  const out = path.resolve(from, o.out ?? 'codesentinel-reports');
  if (!(await fs.stat(folder).catch(() => null))?.isDirectory()) throw new UsageError(`There is no folder ${folder}`);

  // The command runs on the user's own computer, for that user, whatever the web server is set up for.
  const { config } = await import('../src/config.js');
  config.allowUnauthenticated = true;
  config.firebaseProjectId = '';
  config.host = '127.0.0.1';
  const [{ cancelScan, getScan, newScanId, startScan }, { assertLiveTarget }, { resolveLocalFolder }, { removeScanDir }] = await Promise.all([
    import('../src/services/scanManager.js'), import('../src/services/liveCheck.js'), import('../src/services/localSource.js'), import('../src/utils/cleanup.js')]);
  // The browser app writes the same files, so both use one implementation.
  const shared = (name: string) => import(new URL(`../../frontend/src/services/${name}.ts`, import.meta.url).href);
  const [{ toFullScan, scoreLabel }, { buildWorkbook }, { sarifText }, { compareScans, signed }] = await Promise.all([shared('scoring'), shared('excelExport'), shared('sarif'), shared('scanDiff')]);

  let baseline: ScanResult | null = null;
  if (o.baseline) {
    const file = path.resolve(from, o.baseline);
    try { baseline = JSON.parse(await fs.readFile(file, 'utf8')) as ScanResult; } catch { throw new UsageError(`The baseline ${file} could not be read.`); }
    if (!Array.isArray(baseline?.findings) || !Array.isArray(baseline.engines)) throw new UsageError(`${file} is not a codesentinel.json file.`);
  }

  const id = newScanId();
  const user = 'cli';
  const liveTarget = o['live-url'] ? assertLiveTarget(o['live-url'], o['i-may-test-it']) : undefined;
  const name = plain((o.name ?? path.basename(folder)) || 'project', 100);
  startScan(id, user, name, { type: 'local', folder: await resolveLocalFolder(folder) }, { useAi: o.ai, generateUat: true, ...(liveTarget ? { liveTarget } : {}) });
  // Copied code must not stay behind when someone presses Ctrl+C.
  const stop = () => { void cancelScan(id, user).catch(() => undefined).then(() => removeScanDir(id)).catch(() => undefined).finally(() => process.exit(2)); };
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);

  let shown = '';
  let scan = getScan(id, user);
  while (scan.state === 'queued' || scan.state === 'running') {
    if (scan.stage !== shown) { shown = scan.stage; process.stderr.write(`${scan.stage}...\n`); }
    await new Promise((resolve) => setTimeout(resolve, 100));
    scan = getScan(id, user);
  }
  if (!scan.result) throw new Error(scan.error ?? 'The scan was stopped.');
  const result = scan.result;
  const full = toFullScan(result);

  await fs.mkdir(out, { recursive: true });
  const file = (extension: string) => path.join(out, `codesentinel.${extension}`);
  await Promise.all([
    fs.writeFile(file('json'), JSON.stringify(result, null, 2)), fs.writeFile(file('sarif'), sarifText(full)),
    buildWorkbook(full).xlsx.writeBuffer().then((data: ArrayBuffer) => fs.writeFile(file('xlsx'), Buffer.from(data))),
    ...(result.patch ? [fs.writeFile(path.join(out, 'codesentinel-fixes.patch'), result.patch)] : []),
  ]);

  const open = result.findings.filter((f) => !f.likelyFalsePositive);
  const diff = baseline ? compareScans(toFullScan(baseline), full) as { added: { finding: Finding }[]; fixed: unknown[]; unchanged: unknown[]; score: { before: number; after: number; delta: number }; notes: string[] } : null;
  const judged = diff ? diff.added.map((x) => x.finding) : open;
  say(`\n${name}: health ${result.healthScore}/100, ${scoreLabel(result.healthScore).label.toLowerCase()}`);
  say(`${plain(result.project.coverage.statement, 400)}\n`);
  say(table([[null, 'Severity', 'Open', ...(diff ? ['New'] : [])], ...SEVERITIES.map((s): [Finding['severity'], ...string[]] => [s, s, String(result.severityCounts[s]), ...(diff ? [String(judged.filter((f) => f.severity === s).length)] : [])])]));
  if (diff) {
    say(`\nCompared with the baseline: ${diff.added.length} new, ${diff.fixed.length} fixed, ${diff.unchanged.length} unchanged. Score ${diff.score.before} -> ${diff.score.after} (${signed(diff.score.delta)}).`);
    for (const n of diff.notes) say(n);
  }
  if (judged.length) {
    say(`\n${diff ? 'New findings' : 'Worst findings'}${judged.length > 15 ? ` (15 of ${judged.length})` : ''}:`);
    say(table(judged.slice(0, 15).map((f) => [f.severity, f.severity, plain(f.title, 70), plain(`${f.file}:${f.line}`, 80)])));
  }
  const failed = result.engines.filter((e) => e.state === 'error' || e.state === 'partial');
  if (failed.length) say(`\nNot complete:\n${failed.map((e) => `  ${e.label}: ${plain(e.message, 300)}`).join('\n')}`);
  say(`\nReports: ${out}`);

  const bad = failOn ? judged.filter((f) => SEVERITIES.indexOf(f.severity) <= SEVERITIES.indexOf(failOn)).length : 0;
  if (failOn) say(bad ? `Failed: ${bad} ${diff ? 'new ' : ''}finding${bad === 1 ? '' : 's'} of severity ${failOn.toLowerCase()}${failOn === 'Critical' ? '' : ' or worse'}.` : `Passed: no ${diff ? 'new ' : ''}finding of severity ${failOn.toLowerCase()}${failOn === 'Critical' ? '' : ' or worse'}.`);
  return bad ? 1 : 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().then((code) => process.exit(code), (err: unknown) => {
    const known = err instanceof UsageError || (err as { status?: number }).status !== undefined;
    process.stderr.write(`${known || err instanceof Error ? (err as Error).message : String(err)}${err instanceof UsageError ? `\n\n${HELP}` : ''}\n`);
    process.exit(2);
  });
}
