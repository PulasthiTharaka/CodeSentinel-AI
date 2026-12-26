import { existsSync } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import type { Severity } from '../types.js';
import { mapLimit } from '../utils/concurrency.js';
import { run } from '../utils/exec.js';
import type { EngineOutput } from './externalTools.js';
import type { SourceFile } from './fileFilter.js';
import type { RawFinding } from './secretScanner.js';

const MAX_MANIFESTS = 5;
const MAX_DEPS = 200;
const NAME = /^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/;
/** Registry ranges and dist-tags only: git, file, link and URL specs could reach the host or its network. */
const RANGE = /^[\d^~<>=|*xXvV.\s\-+a-zA-Z]*$/;

/** npm's JS entry point, run through node because npm.cmd needs a shell on Windows. */
export function findNpmCli(): string | null {
  const bin = path.dirname(process.execPath);
  return [
    path.join(bin, 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    path.join(bin, '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    process.env.npm_execpath ?? '',
  ].find((p) => p.endsWith('npm-cli.js') && existsSync(p)) ?? null;
}

interface Manifest {
  file: SourceFile;
  dependencies: Record<string, string>;
  devDependencies: Record<string, string>;
  skipped: string[];
}

export function parseManifest(file: SourceFile): Manifest | null {
  let json: unknown;
  try {
    json = JSON.parse(file.content);
  } catch {
    return null;
  }
  if (typeof json !== 'object' || json === null) return null;
  const skipped: string[] = [];
  let count = 0;
  const pick = (value: unknown): Record<string, string> => {
    const out: Record<string, string> = {};
    if (typeof value !== 'object' || value === null) return out;
    for (const [name, spec] of Object.entries(value)) {
      if (typeof spec === 'string' && spec.length < 100 && NAME.test(name) && RANGE.test(spec) && count < MAX_DEPS) {
        out[name] = spec;
        count++;
      } else skipped.push(name.slice(0, 100));
    }
    return out;
  };
  const pkg = json as Record<string, unknown>;
  return { file, dependencies: pick(pkg.dependencies), devDependencies: pick(pkg.devDependencies), skipped };
}

const lineOf = (file: SourceFile, name: string): number => {
  const i = file.content.indexOf(`"${name}"`);
  return i < 0 ? 1 : file.content.slice(0, i).split('\n').length;
};

/** true = exists, false = 404, null = could not tell. */
export async function packageExists(name: string, signal: AbortSignal): Promise<boolean | null> {
  try {
    const res = await fetch(`https://registry.npmjs.org/${name.replace('/', '%2f')}`, {
      method: 'HEAD', signal: AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
    });
    return res.status === 404 ? false : res.ok ? true : null;
  } catch {
    return null;
  }
}

interface AuditVia { title: string; url: string; severity: string; cwe?: string[]; range: string }
interface AuditReport {
  vulnerabilities?: Record<string, { name: string; severity: string; isDirect: boolean; range: string; effects: string[];
    via: (string | AuditVia)[]; fixAvailable: boolean | { name: string; version: string; isSemVerMajor: boolean } }>;
  error?: { summary?: string };
}

const SEVERITY: Record<string, Severity> = { critical: 'Critical', high: 'High', moderate: 'Medium', low: 'Low', info: 'Info' };

export function parseAudit(report: AuditReport, manifest: Manifest): RawFinding[] {
  const findings: RawFinding[] = [];
  for (const vuln of Object.values(report.vulnerabilities ?? {})) {
    const advisories = vuln.via.filter((v): v is AuditVia => typeof v === 'object');
    // Entries with only string `via` are parents of a vulnerable package reported on its own.
    if (!advisories.length) continue;
    const worst = [...advisories].sort((a, b) => Object.keys(SEVERITY).indexOf(a.severity) - Object.keys(SEVERITY).indexOf(b.severity))[0]!;
    const dev = vuln.name in manifest.devDependencies;
    const fix = vuln.fixAvailable;
    findings.push({
      title: `${vuln.name}: ${worst.title}`,
      severity: SEVERITY[vuln.severity] ?? 'Medium',
      category: 'Dependencies',
      cwe: worst.cwe?.[0] ?? 'CWE-1395',
      file: manifest.file.path,
      line: vuln.isDirect ? lineOf(manifest.file, vuln.name) : 1,
      confidence: 95,
      explanation: `${vuln.isDirect ? 'Direct' : 'Transitive'}${dev ? ' development' : ''} dependency ${vuln.name} (${vuln.range}) has ${advisories.length} known ${advisories.length === 1 ? 'advisory' : 'advisories'}. ${worst.url}`
        + (vuln.effects.length ? ` Pulled in by: ${vuln.effects.join(', ')}.` : ''),
      recommendation: typeof fix === 'object'
        ? `Upgrade ${fix.name} to ${fix.version}${fix.isSemVerMajor ? ' (major version, check for breaking changes)' : ''}.`
        : fix ? 'Run npm audit fix.' : 'No fixed version is published. Replace the package or isolate its use.',
      source: 'npm-audit',
      fix: null,
    });
  }
  return findings;
}

async function auditManifest(manifest: Manifest, workDir: string, signal: AbortSignal): Promise<{ findings: RawFinding[]; error: string | null; lock?: string }> {
  const findings: RawFinding[] = [];
  const names = Object.keys({ ...manifest.dependencies, ...manifest.devDependencies });
  const missing = new Set<string>();
  const exists = await mapLimit(names, 12, (n) => packageExists(n, signal));
  names.forEach((name, i) => {
    if (exists[i] !== false) return;
    missing.add(name);
    const scoped = name.startsWith('@');
    findings.push({
      title: `Package "${name}" is not on the npm registry`,
      severity: scoped ? 'Medium' : 'Critical',
      category: 'AI-Generated Smells',
      cwe: 'CWE-1357',
      file: manifest.file.path,
      line: lineOf(manifest.file, name),
      confidence: scoped ? 50 : 92,
      explanation: scoped
        ? 'This scoped package is not public. It may be private to your organization, or its name may have been invented by an AI assistant.'
        : 'AI assistants sometimes invent package names. Anyone can register this name and have their code run on your next install.',
      recommendation: 'Confirm the intended package, then correct or remove the dependency.',
      source: 'registry-check',
      fix: null,
    });
  });
  const keep = (deps: Record<string, string>) => Object.fromEntries(Object.entries(deps).filter(([n]) => !missing.has(n)));
  const dependencies = keep(manifest.dependencies);
  const devDependencies = keep(manifest.devDependencies);
  if (!Object.keys(dependencies).length && !Object.keys(devDependencies).length) return { findings, error: null };

  const npm = findNpmCli();
  if (!npm) return { findings, error: 'npm was not found on the server' };
  // A clean folder with a rebuilt manifest: no scripts, workspaces, overrides or .npmrc from the project.
  await fs.mkdir(workDir, { recursive: true });
  await fs.writeFile(path.join(workDir, 'package.json'),
    JSON.stringify({ name: 'codesentinel-audit', version: '0.0.0', private: true, dependencies, devDependencies }));
  const common = ['--ignore-scripts', '--no-fund', '--no-update-notifier', '--registry=https://registry.npmjs.org/'];
  const lock = await run(process.execPath, [npm, 'install', '--package-lock-only', '--no-audit', '--legacy-peer-deps', ...common],
    { cwd: workDir, timeoutMs: 180_000, signal });
  if (lock.timedOut) return { findings, error: 'npm took too long to resolve versions, so known vulnerabilities were not checked' };
  if (lock.code !== 0) return { findings, error: 'npm could not resolve the declared versions, so known vulnerabilities were not checked' };
  const resolved = await fs.readFile(path.join(workDir, 'package-lock.json'), 'utf8').catch(() => undefined);
  // npm audit exits non-zero when it finds vulnerabilities, so rely on the JSON.
  const audit = await run(process.execPath, [npm, 'audit', '--json', ...common], { cwd: workDir, timeoutMs: 90_000, signal });
  if (audit.timedOut) return { findings, error: 'npm audit timed out', lock: resolved };
  try {
    const report = JSON.parse(audit.stdout) as AuditReport;
    if (report.error || !report.vulnerabilities) return { findings, error: 'npm audit reported an error', lock: resolved };
    return { findings: [...findings, ...parseAudit(report, manifest)], error: null, lock: resolved };
  } catch {
    return { findings, error: 'npm audit returned no usable output', lock: resolved };
  }
}

export async function auditDependencies(files: SourceFile[], workDir: string, signal: AbortSignal): Promise<EngineOutput & { resolved: { manifest: string; lock: string }[] }> {
  const base = { id: 'npm-audit', label: 'npm audit' };
  const all = files.filter((f) => path.posix.basename(f.path) === 'package.json');
  if (!all.length) return { findings: [], resolved: [], status: { ...base, state: 'skipped', message: 'No package.json in this project.' } };
  const manifests = all.slice(0, MAX_MANIFESTS).map(parseManifest).filter((m) => m !== null);
  const results = await mapLimit(manifests, 2, (m, i) =>
    auditManifest(m, path.join(workDir, `audit-${i}`), signal).catch((err: unknown) => {
      if (signal.aborted) throw err;
      return { findings: [] as RawFinding[], error: 'the audit could not run', lock: undefined };
    }));
  const findings = results.flatMap((r) => r.findings);
  const notes = results.flatMap((r, i) => (r.error ? [`${manifests[i]!.file.path}: ${r.error}`] : []));
  const skipped = manifests.flatMap((m) => m.skipped);
  if (skipped.length) notes.push(`${skipped.length} non-registry or excess dependencies not checked`);
  if (all.length > MAX_MANIFESTS) notes.push(`${all.length - MAX_MANIFESTS} more package.json files not checked`);
  if (manifests.length < Math.min(all.length, MAX_MANIFESTS)) notes.push('some package.json files are not valid JSON');
  const summary = `${findings.length} results from ${manifests.length} package.json ${manifests.length === 1 ? 'file' : 'files'}, resolved to the newest allowed versions.`;
  const resolved = results.flatMap((r, i) => (r.lock ? [{ manifest: manifests[i]!.file.path, lock: r.lock }] : []));
  return { findings, resolved, status: { ...base, state: notes.length ? 'partial' : 'ok', message: [summary, ...notes].join(' ') } };
}
