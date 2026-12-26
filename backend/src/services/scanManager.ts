import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { config } from '../config.js';
import { SEVERITIES, type AiCoverage, type EngineStatus, type Finding, type JobState, type Phase, type ScanResult, type SkippedGroup, type UatCase } from '../types.js';
import { createScanDir, removeScanDir } from '../utils/cleanup.js';
import { HttpError } from '../utils/errors.js';
import { auditWithAi, plainSummary, summarize } from './aiAuditor.js';
import { AiError, aiStatus } from './aiProvider.js';
import { scanAccessibility } from './a11yScanner.js';
import { auditDependencies, packageExists } from './depAudit.js';
import { runGitleaks, runSemgrep } from './externalTools.js';
import { isLockfile, loadSourceFiles, SkipLog } from './fileFilter.js';
import { downloadRepo, type RepoRef } from './githubFetcher.js';
import { checkHygiene } from './hygiene.js';
import { confirmImports, undeclaredImports } from './importChecker.js';
import { copyLocalFolder } from './localSource.js';
import { runLiveCheck } from './liveCheck.js';
import { mapModules, routeModule } from './modules.js';
import { buildPatch } from './patchBuilder.js';
import { buildGraph } from './projectGraph.js';
import { graphStatus, projectReport } from './projectReport.js';
import { extractForms, extractRoutes, toEndpoint } from './routeExtractor.js';
import { countBy, healthScore } from './scoring.js';
import { scanSecrets, type RawFinding } from './secretScanner.js';
import { scanStatic } from './staticRules.js';
import { analyzeSupplyChain } from './supplyChain.js';
import { combineUat, generateUat, templateUat } from './uatGenerator.js';
import { extractZip } from './zipExtractor.js';

export type ScanSource =
  | { type: 'zip'; zipPath: string }
  /** A folder picked in the browser, which already left files out before sending the rest. */
  | { type: 'folder'; zipPath: string; skipped: SkippedGroup[] }
  /** A folder on this computer, already checked by resolveLocalFolder. */
  | { type: 'local'; folder: string }
  | { type: 'github'; ref: RepoRef }
  | { type: 'snippet'; filename: string; code: string };

export interface ScanOptions {
  useAi: boolean;
  generateUat: boolean;
  /** A running copy of the app, already checked by assertLiveTarget. */
  liveTarget?: URL;
}

interface Job {
  id: string;
  uid: string;
  projectName: string;
  source: ScanSource | null;
  options: ScanOptions;
  state: JobState;
  phase: Phase;
  stage: string;
  /** Counts for the current step, such as "120 files copied". */
  detail: string;
  progress: number;
  error: string | null;
  result: ScanResult | null;
  abort: AbortController;
  finishedAt: number;
}

const jobs = new Map<string, Job>();
const queue: Job[] = [];
let runningCount = 0;

const isActive = (j: Job) => j.state === 'queued' || j.state === 'running';

export const newScanId = (): string => randomUUID();

/** Throw before accepting an upload if this user or the server is at capacity. */
export function assertCapacity(uid: string): void {
  if ([...jobs.values()].some((j) => j.uid === uid && isActive(j))) throw new HttpError(409, 'You already have a scan in progress.', 'scan_active');
  if (queue.length >= config.maxQueuedScans) throw new HttpError(503, 'The scanner is busy. Try again in a few minutes.', 'queue_full');
}

export function startScan(id: string, uid: string, projectName: string, source: ScanSource, options: ScanOptions): void {
  assertCapacity(uid);
  const job: Job = { id, uid, projectName, source, options, state: 'queued', phase: 'files', detail: '', stage: 'Waiting to start', progress: 0, error: null, result: null, abort: new AbortController(), finishedAt: 0 };
  jobs.set(id, job);
  queue.push(job);
  pump();
}

function pump(): void {
  while (runningCount < config.maxConcurrentScans && queue.length) {
    const job = queue.shift()!;
    runningCount++;
    void execute(job).finally(() => {
      runningCount--;
      pump();
    });
  }
}

function owned(id: string, uid: string): Job {
  const job = jobs.get(id);
  // The same answer for missing and foreign scans avoids confirming that an ID exists.
  if (!job || job.uid !== uid) throw new HttpError(404, 'Scan not found or expired.', 'not_found');
  return job;
}

export function getScan(id: string, uid: string) {
  const { state, phase, stage, detail, progress, error, result, options } = owned(id, uid);
  return { scanId: id, state, phase, stage, detail, progress, ai: options.useAi && aiStatus().ready, error, result };
}

export async function cancelScan(id: string, uid: string): Promise<void> {
  const job = owned(id, uid);
  const at = queue.indexOf(job);
  if (at >= 0) {
    queue.splice(at, 1);
    job.state = 'cancelled';
    job.finishedAt = Date.now();
    job.source = null;
    await removeScanDir(id);
  } else if (job.state === 'running') job.abort.abort();
  else jobs.delete(id);
}

/** Forget finished results; they hold code excerpts, so they should not linger in memory. */
export function expireResults(): void {
  for (const [id, job] of jobs) if (!isActive(job) && Date.now() - job.finishedAt > config.resultTtlMs) jobs.delete(id);
}

export function abortAll(): void {
  for (const job of jobs.values()) if (isActive(job)) job.abort.abort();
}

async function execute(job: Job): Promise<void> {
  job.state = 'running';
  try {
    job.result = await runPipeline(job);
    job.state = 'done';
    job.stage = 'Complete';
    job.progress = 100;
  } catch (err) {
    if (job.abort.signal.aborted) job.state = 'cancelled';
    else {
      job.state = 'failed';
      job.error = err instanceof HttpError ? err.message : 'The scan failed unexpectedly.';
      if (!(err instanceof HttpError)) console.error(`Scan ${job.id} failed`, err);
    }
  } finally {
    job.finishedAt = Date.now();
    job.source = null;
    // Normally already gone; this covers failures and cancellation.
    await removeScanDir(job.id).catch((err: unknown) => console.error(`Could not remove files for scan ${job.id}`, (err as Error).message));
  }
}

const rank = (f: Finding) => SEVERITIES.indexOf(f.severity) * 1000 - f.confidence;

/** Routes often stand on neighboring lines, so a cross-file result only replaces another one on its own line. */
const reach = (a: Finding, b: Finding) => (a.source !== 'cross-file' && b.source !== 'cross-file' ? 2 : a.cwe === 'CWE-862' || b.cwe === 'CWE-862' ? 0 : 3);

/** Too serious for an AI to dismiss: a person has to look at it. */
export const isLocked = (f: Finding): boolean => f.source !== 'ai' && (f.severity === 'Critical' || f.source === 'secrets' || f.source === 'gitleaks' || f.cwe === 'CWE-798');

/** Apply what the AI said about static results. Serious ones keep their place in the score and are only marked. */
export function applyReviews(findings: Finding[], reviews: ReadonlyMap<string, string>): Finding[] {
  return findings.map((f) => {
    const reviewNote = reviews.get(f.id);
    if (reviewNote === undefined) return f;
    return isLocked(f) ? { ...f, aiDisputed: true, reviewNote } : { ...f, likelyFalsePositive: true, reviewNote };
  });
}

/** Merge reports of the same problem on the same line, preferring the more detailed source. */
export function dedupe(findings: Finding[]): Finding[] {
  const priority: Record<string, number> = { ai: 0, 'cross-file': 1, semgrep: 1, patterns: 2, secrets: 0, gitleaks: 1, 'npm-audit': 0, 'registry-check': 0, 'supply-chain': 0, dast: 0 };
  // An AI result about the same line may add detail, but never takes the place of a serious static one.
  const order = (f: Finding) => (isLocked(f) ? -1 : priority[f.source]!);
  const kept: Finding[] = [];
  for (const f of [...findings].sort((a, b) => order(a) - order(b))) {
    const duplicate = f.category === 'Dependencies' || f.source === 'dast' ? undefined : kept.find((k) => k.file === f.file && Math.abs(k.line - f.line) <= reach(k, f) && k.cwe !== null && k.cwe === f.cwe && (k.source !== f.source || (k.source === 'patterns' && k.line === f.line)));
    if (!duplicate) kept.push(f);
    else if (f.source === 'ai' && f.fix && !duplicate.fix) kept[kept.indexOf(duplicate)] = { ...duplicate, fix: f.fix };
  }
  return kept.sort((a, b) => rank(a) - rank(b));
}

async function runPipeline(job: Job): Promise<ScanResult> {
  const started = Date.now();
  const { signal } = job.abort;
  const source = job.source!;
  const step = async (phase: Phase, stage: string, progress: number, detail = '') => {
    if (signal.aborted) throw new Error('aborted');
    Object.assign(job, { phase, stage, progress, detail });
    // Lets progress requests in between long calculations.
    await new Promise((resolve) => setImmediate(resolve));
  };
  const n = (count: number) => count.toLocaleString('en');

  const work = await createScanDir(job.id);
  const root = path.join(work, 'src');
  await fs.mkdir(root, { recursive: true });
  const skipped = new SkipLog();

  if (source.type === 'snippet') {
    await fs.writeFile(path.join(root, source.filename), source.code, { flag: 'wx' });
  } else if (source.type === 'local') {
    await step('files', 'Filtering files', 5, 'Reading the folder');
    await copyLocalFolder(source.folder, root, skipped, signal, (copied) => { job.detail = `${n(copied)} files copied`; });
  } else {
    if (source.type === 'folder') for (const g of source.skipped) skipped.add(g.reason, g.files, g.folders);
    let zipPath: string;
    if (source.type === 'github') {
      await step('files', 'Downloading repository', 5);
      zipPath = path.join(work, 'repo.zip');
      await downloadRepo(source.ref, zipPath, signal);
    } else zipPath = source.zipPath;
    await step('files', 'Filtering files', 12);
    await extractZip(zipPath, root, signal, (seen, total) => { job.detail = `${n(seen)} of ${n(total)} entries checked`; }, skipped);
    await fs.rm(zipPath, { force: true });
  }

  await step('files', 'Filtering files', 18);
  let files = await loadSourceFiles(root, skipped);
  // Archives usually wrap everything in one folder; drop it from displayed paths.
  const top = files[0]?.path.split('/')[0];
  let scanRoot = root;
  if ((source.type === 'zip' || source.type === 'github') && top && files.every((f) => f.path.startsWith(`${top}/`))) {
    files = files.map((f) => ({ ...f, path: f.path.slice(top.length + 1) }));
    scanRoot = path.join(root, top);
  }
  // Lockfiles are machine-written. They are read for versions and licenses, and never as source code.
  const locks = files.filter((f) => isLockfile(f.path));
  files = files.filter((f) => !isLockfile(f.path));
  if (locks.length) skipped.add('Lockfiles, read only for licenses', locks.length);
  if (!files.length) throw new HttpError(422, 'No supported source files were found.', 'no_files');

  await step('static', 'Running static rules', 25, `${n(files.length)} files, ${n(skipped.files)} left out`);
  const secrets = scanSecrets(files);
  const routes = extractRoutes(files);
  const patterns = await scanStatic(files, routes, signal);
  await step('static', 'Checking accessibility and code hygiene', 32);
  const accessibility = await scanAccessibility(files, signal);
  const hygiene = await checkHygiene(files, { wholeProject: source.type !== 'snippet' }, signal);
  await step('static', 'Checking dependencies', 38);
  const live = job.options.liveTarget;
  const [deps, imports, semgrep, gitleaks, dast] = await Promise.all([
    auditDependencies(files, work, signal), confirmImports(undeclaredImports(files), (name) => packageExists(name, signal)),
    runSemgrep(scanRoot, signal), runGitleaks(scanRoot, work, signal),
    // The site may be down. That must not cost the user the rest of the scan.
    live ? runLiveCheck(live, signal).catch((err: unknown) => { if (signal.aborted || !(err instanceof HttpError)) throw err; return { report: undefined, findings: [], status: { id: 'live', label: 'Live app check', state: 'error' as const, message: err.message } }; }) : null,
  ]);
  // Everything after this works from memory, so the source leaves the disk now.
  await removeScanDir(job.id).catch(() => undefined);

  await step('graph', 'Cross-file analysis', 42, `${n(routes.length)} routes`);
  const forms = extractForms(files);
  const graph = buildGraph(files, routes, forms);
  const areas = mapModules(files, routes);

  const supply = analyzeSupplyChain(files, locks, deps.resolved);
  const engines: EngineStatus[] = [
    { id: 'secrets', label: 'Secret detector', state: 'ok', message: `${secrets.length} results. Files checked: ${files.length}.` },
    { id: 'patterns', label: 'Static rules', state: 'ok', message: `${patterns.length} results from the built-in rules. Routes checked: ${routes.length}.` },
    graphStatus(graph),
    { id: 'imports', label: 'Import check', state: 'ok', message: `Imported packages missing from package.json: ${imports.length}.` },
    { id: 'a11y', label: 'Accessibility', state: accessibility.elementsChecked ? 'ok' : 'skipped', message: accessibility.elementsChecked ? `${accessibility.totalIssues} results. Elements checked: ${accessibility.elementsChecked}.` : 'No JSX or HTML files to check.' },
    { id: 'hygiene', label: 'Hygiene', state: 'ok', message: `${hygiene.totalIssues} results. Code files checked: ${hygiene.metrics.codeFiles}.` },
    deps.status, supply.status, ...(dast ? [dast.status] : []), semgrep.status, gitleaks.status,
  ];
  let counter = 0;
  const withId = (f: RawFinding): Finding => ({ ...f, id: `F_${String(++counter).padStart(3, '0')}`, module: f.source === 'dast' ? 'Live app' : areas.of(f.file) });
  let findings = [...secrets, ...patterns, ...graph.findings, ...imports, ...deps.findings, ...supply.findings, ...(dast?.findings ?? []), ...semgrep.findings, ...gitleaks.findings].map(withId);

  // The static layer can report one problem twice, so merge before the AI reviews the list.
  findings = dedupe(findings);
  for (const f of forms) f.module = areas.of(f.file);
  for (const i of [...accessibility.issues, ...hygiene.issues]) i.module = areas.of(i.file);
  const endpoints = routes.map((r) => ({ ...toEndpoint(r), module: routeModule(r.path, r.method) }));
  const ai = aiStatus();
  const useAi = job.options.useAi && ai.ready;
  let aiAudited = 0;
  let aiModel: string | null = null;
  let aiFailed = false;
  let aiCoverage: AiCoverage | null = null;

  if (useAi) {
    await step('ai', `AI deep audit with ${ai.label}`, 45);
    const audit = await auditWithAi(files, findings, { connected: graph.connected, moduleOf: areas.of, describe: graph.describe }, signal, (done, total, read) => {
      job.progress = 45 + Math.round((done / total) * 35);
      job.detail = `${done} of ${total} requests, ${n(read)} files audited`;
    });
    aiAudited = audit.auditedFiles;
    aiCoverage = audit.coverage;
    aiModel = audit.models.join(', ') || ai.model;
    aiFailed = audit.status.state === 'error';
    findings = applyReviews(findings, audit.reviews);
    findings.push(...audit.findings.map(withId));
    engines.push(audit.status);
  } else {
    engines.push({ id: 'ai', label: 'AI audit', state: 'skipped',
      message: job.options.useAi ? `No AI provider is ready, so only static checks ran. ${ai.setup}` : 'Not used. This was a static-only scan, and no code was sent to an AI service.' });
  }
  findings = dedupe(findings);

  let uatCases: UatCase[] = [];
  if (job.options.generateUat) {
    await step('tests', 'Generating UAT, load and test pack', 82);
    const uat = { id: 'uat', label: 'UAT generator' };
    // A provider that just failed would only make the user wait again.
    if (useAi && !aiFailed) {
      try {
        const written = await generateUat({ projectName: job.projectName, endpoints, forms, files }, signal);
        uatCases = combineUat(written, templateUat(endpoints, forms));
        engines.push({ ...uat, state: 'ok', message: `${written.length} test cases written by ${ai.label}, and ${uatCases.length - written.length} added by rules so that every module is covered.` });
      } catch (err) {
        if (!(err instanceof AiError)) throw err;
        uatCases = templateUat(endpoints, forms);
        engines.push({ ...uat, state: 'partial', message: `${err.message}. ${uatCases.length} rule-based cases were used instead.` });
      }
    } else {
      uatCases = templateUat(endpoints, forms);
      engines.push({ ...uat, state: uatCases.length ? 'ok' : 'skipped', message: uatCases.length ? `${uatCases.length} test cases built from the detected routes and forms.` : 'No routes or forms were found to test.' });
    }
  }

  await step('tests', 'Writing the summary', 94);
  const patch = buildPatch(files, findings, hygiene.issues, source.type !== 'snippet');
  const score = healthScore(findings);
  let summary = plainSummary(findings, score);
  if (useAi && aiAudited > 0) {
    try {
      summary = (await summarize(job.projectName, findings, score, signal)) || summary;
    } catch (err) {
      if (!(err instanceof AiError)) throw err;
    }
  }
  return {
    scanId: job.id, projectName: job.projectName, sourceType: source.type, createdAt: new Date().toISOString(), durationMs: Date.now() - started,
    summary, healthScore: score, ...countBy(findings),
    fileStats: { scanned: files.length, ignored: skipped.files, totalLines: files.reduce((n, f) => n + f.content.split('\n').length, 0), aiAudited },
    findings, endpoints, forms, uatCases, engines, accessibility, hygiene,
    project: projectReport(files, skipped, areas, graph, aiCoverage, useAi ? ai.label : null, findings, supply.report),
    ...(dast?.report ? { live: dast.report } : {}), ...(patch ? { patch } : {}),
    // Named only when the AI really read code, so a failed provider is not credited.
    aiProvider: aiAudited > 0 ? ai.label : null, aiModel: aiAudited > 0 ? aiModel : null,
  };
}
