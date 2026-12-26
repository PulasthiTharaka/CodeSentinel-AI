import fs from 'node:fs/promises';
import path from 'node:path';
import { config } from '../config.js';
import type { EngineStatus, Severity } from '../types.js';
import { gitleaksVersion, run, semgrepVersion } from '../utils/exec.js';
import { maskSecret, type RawFinding } from './secretScanner.js';

export interface EngineOutput {
  findings: RawFinding[];
  status: EngineStatus;
}

const relative = (root: string, file: string): string =>
  path.relative(root, path.resolve(root, file)).split(path.sep).join('/');

interface SemgrepResult {
  check_id: string;
  path: string;
  start: { line: number };
  extra: { message: string; severity: string; metadata?: { cwe?: string | string[]; confidence?: string; category?: string } };
}

export async function runSemgrep(root: string, signal: AbortSignal): Promise<EngineOutput> {
  const base = { id: 'semgrep', label: 'Semgrep' };
  const version = await semgrepVersion();
  if (version === null) {
    return { findings: [], status: { ...base, state: 'unavailable', message: 'semgrep is not installed on the server. The built-in pattern rules ran instead.' } };
  }
  try {
    const res = await run('semgrep', ['scan', '--json', '--quiet', '--metrics=off', '--disable-version-check', '--no-git-ignore',
      '--config', config.semgrepConfig, '.'], { cwd: root, timeoutMs: 300_000, signal });
    if (res.timedOut) throw new Error('timed out');
    const parsed = JSON.parse(res.stdout) as { results: SemgrepResult[] };
    const severity: Record<string, Severity> = { CRITICAL: 'Critical', ERROR: 'High', HIGH: 'High', WARNING: 'Medium', MEDIUM: 'Medium' };
    const findings = parsed.results.map((r): RawFinding => {
      const meta = r.extra.metadata ?? {};
      const cwe = Array.isArray(meta.cwe) ? meta.cwe[0] : meta.cwe;
      return {
        title: (r.check_id.split('.').pop() ?? r.check_id).replace(/-/g, ' '),
        severity: severity[r.extra.severity] ?? 'Low',
        category: meta.category === 'performance' ? 'Performance' : meta.category === 'correctness' ? 'Logic/Edge Cases' : 'Security',
        cwe: cwe?.match(/CWE-\d+/)?.[0] ?? null,
        file: relative(root, r.path),
        line: r.start.line,
        confidence: meta.confidence === 'HIGH' ? 90 : meta.confidence === 'LOW' ? 50 : 70,
        explanation: r.extra.message,
        recommendation: `Review Semgrep rule ${r.check_id}.`,
        source: 'semgrep',
        fix: null,
      };
    });
    return { findings, status: { ...base, state: 'ok', message: `Version ${version}: ${findings.length} results.` } };
  } catch (err) {
    if (signal.aborted) throw err;
    return { findings: [], status: { ...base, state: 'error', message: 'semgrep is installed but did not finish successfully.' } };
  }
}

interface GitleaksResult { Description: string; File: string; StartLine: number; Secret: string; RuleID: string }

export async function runGitleaks(root: string, workDir: string, signal: AbortSignal): Promise<EngineOutput> {
  const base = { id: 'gitleaks', label: 'Gitleaks' };
  const version = await gitleaksVersion();
  if (version === null) {
    return { findings: [], status: { ...base, state: 'unavailable', message: 'gitleaks is not installed on the server. The built-in secret detector ran instead.' } };
  }
  const report = path.join(workDir, 'gitleaks.json');
  try {
    const res = await run('gitleaks', ['detect', '--no-git', '--source', root, '--report-format', 'json', '--report-path', report,
      '--no-banner', '--exit-code', '0'], { timeoutMs: 120_000, signal });
    if (res.code !== 0) throw new Error('gitleaks failed');
    const rows = (JSON.parse(await fs.readFile(report, 'utf8')) ?? []) as GitleaksResult[];
    const findings = rows.map((r): RawFinding => ({
      title: `${r.RuleID.replace(/-/g, ' ')} found in source`,
      severity: 'High', category: 'Security', cwe: 'CWE-798',
      file: relative(root, r.File), line: r.StartLine, confidence: 85,
      explanation: `${r.Description} (${maskSecret(r.Secret)})`,
      recommendation: 'Revoke and rotate the credential, then load it from an environment variable or secret manager.',
      source: 'gitleaks', fix: null,
    }));
    return { findings, status: { ...base, state: 'ok', message: `Version ${version}: ${findings.length} results.` } };
  } catch (err) {
    if (signal.aborted) throw err;
    return { findings: [], status: { ...base, state: 'error', message: 'gitleaks is installed but did not finish successfully.' } };
  }
}
