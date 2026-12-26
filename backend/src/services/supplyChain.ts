import path from 'node:path';
import type { EngineStatus, LicenseKind, SupplyChainReport } from '../types.js';
import type { SourceFile } from './fileFilter.js';
import { finding, type Meta } from './rule.js';
import type { RawFinding } from './secretScanner.js';

/** Licenses, install scripts, loose versions and abandoned packages. Reads package.json and lockfiles, and runs nothing. */
const MAX_REPORTS = 40;

/** Harmless, may be used with conditions, or a problem in a closed product. Higher is stricter. */
const ORDER: LicenseKind[] = ['permissive', 'unknown', 'weak-copyleft', 'copyleft', 'restricted'];

function classifyOne(id: string): LicenseKind {
  if (/SSPL|BUSL|Commons-?Clause|Elastic|PolyForm|-NC\b|NonCommercial|^UNLICENSED$/i.test(id)) return 'restricted';
  if (/LGPL|LESSER GENERAL PUBLIC|MPL|EPL|CDDL|EUPL|OSL|MS-RL/i.test(id)) return 'weak-copyleft';
  if (/GPL|GENERAL PUBLIC LICENSE/i.test(id)) return 'copyleft';
  if (!id || /^SEE LICENSE|^unknown$/i.test(id)) return 'unknown';
  return 'permissive';
}

/** With OR the user of the package may choose, with AND every license applies. */
export function classifyLicense(expression: string): LicenseKind {
  const strictness = (k: LicenseKind) => ORDER.indexOf(k);
  const ids = (s: string) => s.replace(/[()]/g, ' ').trim();
  // "GPL-2.0 WITH Classpath-exception-2.0" allows linking.
  if (/\bWITH\s+(?:Classpath|LLVM|GCC|Font)/i.test(expression)) return 'weak-copyleft';
  const text = ids(expression);
  if (/\sOR\s/i.test(text)) return text.split(/\s+OR\s+/i).map((p) => classifyLicense(p)).sort((a, b) => strictness(a) - strictness(b))[0]!;
  return text.split(/\s+AND\s+/i).map((p) => classifyOne(p.trim())).sort((a, b) => strictness(b) - strictness(a))[0]!;
}

const licenseText = (v: unknown): string => {
  if (typeof v === 'string') return v.trim().slice(0, 100);
  if (Array.isArray(v)) return v.map(licenseText).filter(Boolean).join(' OR ').slice(0, 100);
  return v && typeof v === 'object' ? licenseText((v as { type?: unknown }).type ?? '') : '';
};

interface Locked { name: string; version: string; license: string; dev: boolean; script: boolean; deprecated: string }

/** Packages of a package-lock.json, version 2 or 3. Version 1 holds no licenses. */
export function readLock(text: string): Locked[] {
  let json: { packages?: Record<string, Record<string, unknown>> };
  try { json = JSON.parse(text) as typeof json; } catch { return []; }
  if (!json || typeof json !== 'object' || !json.packages || typeof json.packages !== 'object') return [];
  const found: Locked[] = [];
  for (const [at, p] of Object.entries(json.packages)) {
    const name = at.split('node_modules/').at(-1)!;
    if (!at.includes('node_modules/') || !p || typeof p !== 'object' || p.link === true) continue;
    found.push({ name: name.slice(0, 200), version: String(p.version ?? '').slice(0, 50), license: licenseText(p.license), dev: p.dev === true || p.devOptional === true, script: p.hasInstallScript === true, deprecated: typeof p.deprecated === 'string' ? p.deprecated.slice(0, 200) : p.deprecated ? 'No reason given.' : '' });
  }
  return found;
}

const FETCH = /\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-Expression|iex|certutil|bitsadmin)\b/i;
const HIDDEN = /\beval\b|\bbase64\b|\batob\b|\bnode\s+(?:-e|--eval|-p)\b|\bpython3?\s+-c\b|\bpowershell(?:\.exe)?\b|\bpwsh\b|\|\s*(?:ba|z)?sh\b|\/dev\/tcp|\\x[0-9a-f]{2}/i;
const SHELL = /\b(?:ba|z)?sh\s+(?:-c|\S+\.sh)|\bcmd(?:\.exe)?\s+\/c|\bchmod\b|\brm\s+-rf\b/i;

const supply = (meta: Meta, file: string, line: number): RawFinding => ({ ...finding(meta, file, line), source: 'supply-chain' });

export function analyzeSupplyChain(files: SourceFile[], locks: SourceFile[], resolved: { manifest: string; lock: string }[]): { findings: RawFinding[]; report: SupplyChainReport | null; status: EngineStatus } {
  const base = { id: 'supply-chain', label: 'Licenses and supply chain' };
  const manifests = files.filter((f) => path.posix.basename(f.path) === 'package.json');
  if (!manifests.length) return { findings: [], report: null, status: { ...base, state: 'skipped', message: 'No package.json in this project.' } };
  const findings: RawFinding[] = [];
  const add = (meta: Meta, file: string, line: number) => { if (findings.length < MAX_REPORTS * 3) findings.push(supply(meta, file, line)); };
  let unpinned = 0;
  let ownLicense: LicenseKind = 'unknown';
  const direct = new Map<string, { file: string; line: number; dev: boolean }>();

  for (const f of manifests) {
    let pkg: Record<string, unknown>;
    try { pkg = JSON.parse(f.content) as Record<string, unknown>; } catch { continue; }
    if (!pkg || typeof pkg !== 'object') continue;
    const lineOf = (text: string, from = 0) => { const i = f.content.indexOf(text, from); return i < 0 ? 1 : f.content.slice(0, i).split('\n').length; };
    const license = licenseText(pkg.license);
    if (license && classifyLicense(license) === 'copyleft') ownLicense = 'copyleft';

    for (const [group, dev] of [['dependencies', false], ['optionalDependencies', false], ['devDependencies', true]] as const) {
      const deps = pkg[group];
      if (!deps || typeof deps !== 'object') continue;
      const start = Math.max(0, f.content.indexOf(`"${group}"`));
      const loose: string[] = [];
      const remote: string[] = [];
      for (const [name, spec] of Object.entries(deps)) {
        if (typeof spec !== 'string') continue;
        if (!direct.has(name) || !dev) direct.set(name, { file: f.path, line: lineOf(`"${name}"`, start), dev });
        if (/^(?:\*|x|latest|next|canary|)$/i.test(spec.trim()) || /^>=?\s*[\d.]+$/.test(spec.trim())) loose.push(name);
        else if (/^(?:git|http|github:|gitlab:|bitbucket:)|^[\w.-]+\/[\w.-]+(?:#.*)?$/i.test(spec) && !/#[0-9a-f]{40}$/i.test(spec)) remote.push(name);
      }
      unpinned += loose.length + remote.length;
      for (const name of loose.slice(0, 10)) add({
        title: `Any version of "${name}" is accepted`, severity: dev ? 'Low' : 'Medium', category: 'Dependencies', cwe: 'CWE-1357', confidence: 92,
        explanation: 'The version is "*", "latest" or has no upper limit. A broken or hijacked release is installed the next time someone installs without a lockfile, and nobody notices the change.',
        recommendation: 'Write the version you tested, such as ^4.2.0, and commit the lockfile.',
      }, f.path, lineOf(`"${name}"`, start));
      for (const name of remote.slice(0, 10)) add({
        title: `"${name}" is installed from an address, not from the registry`, severity: 'Medium', category: 'Dependencies', cwe: 'CWE-829', confidence: 84,
        explanation: 'The code behind this address can change at any time, and npm audit does not check it.', recommendation: 'Use a published version, or add the full commit ID after #.',
      }, f.path, lineOf(`"${name}"`, start));
    }

    const scripts = pkg.scripts && typeof pkg.scripts === 'object' ? (pkg.scripts as Record<string, unknown>) : {};
    for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
      const command = scripts[hook];
      if (typeof command !== 'string') continue;
      // A script file next to package.json can hide the same thing one step further away.
      const target = /\b(?:node|sh|bash|tsx|python3?)\s+(?:\.\/)?([\w./-]+\.\w+)/.exec(command)?.[1];
      const script = target && files.find((x) => x.path === path.posix.join(path.posix.dirname(f.path), target));
      const inside = script ? script.content : '';
      const fetches = FETCH.test(command) || (inside && /\bhttps?:\/\//.test(inside) && /\b(?:exec|execSync|spawn|eval|chmod|Function)\b/.test(inside));
      const hides = HIDDEN.test(command);
      if (!fetches && !hides && !SHELL.test(command)) continue;
      add({
        title: `The ${hook} script ${fetches ? 'downloads something' : hides ? 'runs code given as text' : 'runs shell commands'}`, severity: fetches || hides ? 'High' : 'Medium', category: 'Dependencies', cwe: 'CWE-829', confidence: fetches && hides ? 92 : fetches || hides ? 84 : 66,
        explanation: `It runs by itself on every computer that installs this project, including build servers with access to secrets.${script ? ` The commands are in ${script.path}.` : ''} Attacks on npm packages mostly use exactly this step.`,
        recommendation: 'Move the step into a command that people start on purpose. If a download is needed, fix its version and check its checksum.',
      }, f.path, lineOf(`"${hook}"`));
    }
  }

  // The lockfile of the project shows what is really installed. The one npm just made fills the gaps.
  const own = locks.flatMap((l) => readLock(l.content));
  const made = resolved.flatMap((r) => readLock(r.lock));
  const byName = new Map(made.map((p) => [`${p.name}@${p.version}`, p]));
  const anyVersion = new Map(made.map((p) => [p.name, p]));
  const packages = new Map<string, Locked>();
  for (const p of own.length ? own : made) {
    const twin = byName.get(`${p.name}@${p.version}`) ?? anyVersion.get(p.name);
    const seen = packages.get(`${p.name}@${p.version}`);
    packages.set(`${p.name}@${p.version}`, { ...p, license: p.license || twin?.license || '', deprecated: p.deprecated || byName.get(`${p.name}@${p.version}`)?.deprecated || '', dev: p.dev && (seen?.dev ?? true) });
  }
  const list = [...packages.values()];
  const place = (name: string) => direct.get(name) ?? { file: manifests[0]!.path, line: 1, dev: false };
  const groups = new Map<string, Locked[]>();
  for (const p of list) groups.set(p.license || 'Not stated', [...(groups.get(p.license || 'Not stated') ?? []), p]);

  for (const [license, members] of groups) {
    const kind = license === 'Not stated' ? 'unknown' : classifyLicense(license);
    if (kind === 'permissive' || kind === 'unknown') continue;
    // A project under the same kind of license may use these packages freely.
    if (kind === 'copyleft' && ownLicense === 'copyleft') continue;
    const network = /AGPL|SSPL/i.test(license);
    for (const p of members.filter((m, i) => members.findIndex((o) => o.name === m.name) === i).slice(0, 8)) {
      const at = place(p.name);
      add({
        title: `${kind === 'weak-copyleft' ? 'License with conditions' : kind === 'copyleft' ? 'Copyleft license' : 'License limits commercial use'} (${license}): ${p.name}`,
        severity: p.dev ? 'Low' : kind === 'weak-copyleft' ? 'Low' : 'High', category: 'Dependencies', cwe: null, confidence: 88,
        explanation: `${kind === 'weak-copyleft' ? 'Changes to the package itself must be published under the same license.' : kind === 'copyleft' ? `If you hand out a product that contains it, ${network ? 'or only let people use it over a network, ' : ''}you may have to publish your own source code under the same license.` : 'The license does not allow every commercial use without a separate agreement.'}${p.dev ? ' It is a development tool here, so it is normally not part of the product.' : ''}${direct.has(p.name) ? '' : ' Another package brings it in.'} This is a technical hint, not legal advice.`,
        recommendation: p.dev ? 'Check that it does not end up in the build.' : 'Ask whoever handles licenses, buy a commercial license if there is one, or replace the package.',
      }, at.file, at.line);
    }
  }
  const unstated = list.filter((p) => !p.license && direct.has(p.name) && !place(p.name).dev);
  for (const p of unstated.slice(0, 5)) add({
    title: `No license stated: ${p.name}`, severity: 'Low', category: 'Dependencies', cwe: null, confidence: 60, explanation: 'Without a license you have no stated right to use the package.', recommendation: 'Look in its repository, and ask the author if nothing is stated there.',
  }, place(p.name).file, place(p.name).line);

  const old = list.filter((p) => p.deprecated);
  for (const p of old.filter((o, i) => old.findIndex((x) => x.name === o.name) === i).sort((a, b) => Number(direct.has(b.name)) - Number(direct.has(a.name))).slice(0, 15)) {
    const at = place(p.name);
    add({
      title: `Deprecated package: ${p.name}@${p.version}`, severity: direct.has(p.name) && !p.dev ? 'Medium' : 'Low', category: 'Dependencies', cwe: 'CWE-1104', confidence: 92,
      explanation: `Its author no longer supports this version${direct.has(p.name) ? '' : ', which another package brings in'}, so security problems are not fixed. Message from the author: "${p.deprecated.replace(/\s+/g, ' ')}"`,
      recommendation: direct.has(p.name) ? 'Move to the version or package that the author names.' : 'Update the package that depends on it.',
    }, at.file, at.line);
  }
  const runs = [...new Set(list.filter((p) => p.script).map((p) => p.name))].sort();

  const names = [...new Set(list.map((p) => p.name))].length;
  const basisText = own.length ? 'package-lock.json of the project' : made.length ? 'versions that npm would install today' : 'package.json only';
  return {
    findings,
    report: {
      packages: names, basis: basisText, installScripts: runs.slice(0, 50), deprecated: new Set(old.map((p) => p.name)).size, unpinned,
      licenses: [...groups].map(([name, m]) => { const unique = [...new Set(m.map((p) => p.name))]; return { name, kind: name === 'Not stated' ? 'unknown' as const : classifyLicense(name), packages: unique.length, examples: unique.slice(0, 5) }; })
        .sort((a, b) => ORDER.indexOf(b.kind) - ORDER.indexOf(a.kind) || b.packages - a.packages).slice(0, 40),
    },
    status: { ...base, state: list.length ? 'ok' : 'partial', message: list.length ? `${findings.length} results. Licenses of ${names} packages read from the ${basisText}.` : `${findings.length} results. Licenses could not be read, because there is no usable lockfile and npm could not be reached.` },
  };
}
