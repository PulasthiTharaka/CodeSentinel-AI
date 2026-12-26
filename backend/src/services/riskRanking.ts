import type { Finding } from '../types.js';
import type { SourceFile } from './fileFilter.js';

/** Decides which files an AI provider reads first. Uses no AI, so the same project always gets the same order. */
export const HIGH_RISK = 60;

const PATHS: [RegExp, number][] = [
  [/\.rules$/i, 100],
  [/auth|login|session|token|jwt|password|crypt|permission|security/i, 60],
  [/pay|checkout|billing|invoice|order|cart|refund|wallet|stripe/i, 60],
  [/admin|role/i, 55],
  [/(?:^|\/)(?:api|routes?|controllers?|middlewares?|handlers?|functions)\/|(?:route|controller|middleware|webhook|server)s?\.\w+$/i, 60],
  [/upload|user|account|profile|query|repositor|(?:^|\/)(?:db|database|models?)\b/i, 40],
  [/\.(?:sql|prisma)$/i, 35],
  [/form|config|\.(?:php|cs|py)$/i, 25],
];
const SIGNALS: [RegExp, number][] = [
  [/\b(?:req|request)\.(?:body|query|params|headers)|\$_(?:GET|POST|REQUEST)|\[From(?:Body|Query)\]/, 25],
  [/\.query\(|\bprisma\b|\bcollection\(|\bdoc\(|\bSELECT\b[\s\S]{0,200}\bFROM\b/, 20],
  [/\b(?:exec|spawn|eval)\(|innerHTML|dangerouslySetInnerHTML|v-html/, 25],
  [/jsonwebtoken|bcrypt|verifyIdToken|createHash|signInWith/, 20],
  [/<form\b|onSubmit/, 15],
];

export function riskOf(file: SourceFile, connected: ReadonlySet<string>, hits: number): number {
  const byPath = Math.max(0, ...PATHS.filter(([re]) => re.test(file.path)).map(([, n]) => n));
  const byCode = SIGNALS.reduce((n, [re, s]) => n + (re.test(file.content) ? s : 0), 0);
  let score = 5 + byPath * 0.95 + byCode + (connected.has(file.path) ? 10 : 0) + Math.min(30, hits * 15);
  if (/\.(?:rules)$/i.test(file.path)) score = Math.max(score, 90);
  if (/(?:^|\/)(?:tests?|__tests__|mocks?|fixtures|stories|examples?)\//i.test(file.path)) score *= 0.3;
  else if (/\.config\.\w+$|(?:^|\/)(?:icons?|assets|locales?|i18n|theme|types)\//i.test(file.path)) score *= 0.5;
  return Math.round(score);
}

export interface RankedFile { file: SourceFile; risk: number; high: boolean }

/**
 * High-risk files first. Inside a tier, files of one feature stay together,
 * so that a page, its route and its data access often share a request.
 */
export function rankFiles(files: SourceFile[], findings: Finding[], connected: ReadonlySet<string>, moduleOf: (path: string) => string): RankedFile[] {
  const hits = new Map<string, number>();
  for (const f of findings) if (['Critical', 'High'].includes(f.severity)) hits.set(f.file, (hits.get(f.file) ?? 0) + 1);
  const ranked = files.map((file) => { const risk = riskOf(file, connected, hits.get(file.path) ?? 0); return { file, risk, high: risk >= HIGH_RISK, module: moduleOf(file.path) }; });
  const top = new Map<string, number>();
  for (const r of ranked) { const key = `${r.high} ${r.module}`; top.set(key, Math.max(top.get(key) ?? 0, r.risk)); }
  return ranked.sort((a, b) => Number(b.high) - Number(a.high) || top.get(`${b.high} ${b.module}`)! - top.get(`${a.high} ${a.module}`)! || a.module.localeCompare(b.module) || b.risk - a.risk || a.file.path.localeCompare(b.file.path))
    .map(({ module: _m, ...r }) => r);
}
