import type { Finding, Severity } from '../types.js';
import { isEnvFile, type SourceFile } from './fileFilter.js';

export type RawFinding = Omit<Finding, 'id'>;

interface SecretRule {
  name: string;
  /** The secret itself must be in the named group `s`. */
  re: RegExp;
  severity: Severity;
  confidence: number;
  /** Generic rules also need the value to look random. */
  generic?: boolean;
}

const RULES: SecretRule[] = [
  { name: 'Private key', re: /(?<s>-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)(?!["'`]\s*[),;])/g, severity: 'Critical', confidence: 97 },
  { name: 'AWS access key ID', re: /\b(?<s>(?:AKIA|ASIA)[0-9A-Z]{16})\b/g, severity: 'Critical', confidence: 95 },
  { name: 'AWS secret access key', re: /aws[\w.-]{0,20}secret[\w.-]{0,20}["']?\s*[:=]\s*["'`]?(?<s>[A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/gi, severity: 'Critical', confidence: 93 },
  { name: 'Anthropic API key', re: /\b(?<s>sk-ant-[A-Za-z0-9_-]{20,})/g, severity: 'Critical', confidence: 97 },
  { name: 'OpenAI API key', re: /\b(?<s>sk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,})/g, severity: 'Critical', confidence: 90 },
  { name: 'GitHub token', re: /\b(?<s>gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})/g, severity: 'Critical', confidence: 97 },
  { name: 'Stripe live secret key', re: /\b(?<s>[sr]k_live_[A-Za-z0-9]{20,})/g, severity: 'Critical', confidence: 97 },
  { name: 'Slack token', re: /\b(?<s>xox[abeprs]-[A-Za-z0-9-]{20,})/g, severity: 'High', confidence: 93 },
  { name: 'SendGrid API key', re: /\b(?<s>SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{30,})/g, severity: 'Critical', confidence: 96 },
  { name: 'npm access token', re: /\b(?<s>npm_[A-Za-z0-9]{36})\b/g, severity: 'Critical', confidence: 96 },
  // Firebase web keys are identifiers by design, hence the low severity.
  { name: 'Google / Firebase API key', re: /\b(?<s>AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])/g, severity: 'Low', confidence: 80 },
  { name: 'JSON Web Token', re: /\b(?<s>eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/g, severity: 'Medium', confidence: 80 },
  { name: 'Database URL with password', re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?):\/\/[^\s:"'`/@]+:(?<s>[^\s@"'`$<>{}]{3,})@/gi, severity: 'Critical', confidence: 90 },
  { name: 'Hardcoded credential', re: /(?:pass(?:word|wd)?|secret|api[_-]?key|access[_-]?token|auth[_-]?token|jwt[_-]?secret|private[_-]?key|client[_-]?secret)["']?\s*(?::\s*string\s*)?[:=]\s*["'`](?<s>[^"'`\s]{8,200})["'`]/gi, severity: 'High', confidence: 72, generic: true },
];

const ENV_RULE: SecretRule = {
  name: 'Secret in committed environment file',
  re: /^\s*(?:export\s+)?[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|PRIVATE_KEY|API_KEY)[A-Z0-9_]*\s*=\s*["']?(?<s>[^\s"'#]{8,})/gim,
  severity: 'High', confidence: 80, generic: true,
};

const PLACEHOLDER = /^(?:your|my|the|some|change|replace|insert|enter|example|sample|dummy|fake|test|todo|xxx+|\*{3,}|<|\$\{|\{\{|%|process\.env|import\.meta)|change.?me|placeholder|example|your[-_]|xxxx|\.\.\./i;

function entropy(s: string): number {
  const counts = new Map<string, number>();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) h -= (n / s.length) * Math.log2(n / s.length);
  return h;
}

function looksReal(value: string): boolean {
  if (PLACEHOLDER.test(value)) return false;
  // Prose, identifiers and i18n keys tend to be low entropy or letters only.
  if (/^[a-z]+(?:[ ._-][a-z]+)*$/i.test(value) && value.length < 24) return false;
  return entropy(value) >= 2.8;
}

interface Hit { rule: SecretRule; index: number; value: string }

function findHits(file: SourceFile): Hit[] {
  const hits: Hit[] = [];
  const template = /\.(example|sample|template|dist)$/i.test(file.path);
  for (const rule of isEnvFile(file.path) ? [...RULES, ENV_RULE] : RULES) {
    if (rule.generic && template) continue;
    for (const m of file.content.matchAll(rule.re)) {
      const value = m.groups?.s;
      if (!value || (rule.generic ? !looksReal(value) : /example/i.test(value))) continue;
      const index = m.index + m[0].lastIndexOf(value);
      // Specific rules come first, so an overlapping generic hit is a duplicate.
      if (hits.some((h) => index < h.index + h.value.length && h.index < index + value.length)) continue;
      hits.push({ rule, index, value });
    }
  }
  return hits;
}

export const maskSecret = (s: string): string => (s.startsWith('-----') ? s : `${s.slice(0, 4)}…(${s.length} chars)`);

export function scanSecrets(files: SourceFile[]): RawFinding[] {
  const findings: RawFinding[] = [];
  for (const file of files) {
    for (const { rule, index, value } of findHits(file)) {
      const line = file.content.slice(0, index).split('\n').length;
      const inTest = /(^|\/)(tests?|__tests__|fixtures|mocks?)\/|\.(test|spec)\./i.test(file.path);
      const web = rule.name.startsWith('Google');
      findings.push({
        title: `${rule.name} found in source`,
        severity: inTest && rule.severity !== 'Low' ? 'Medium' : rule.severity,
        category: 'Security',
        cwe: 'CWE-798',
        file: file.path,
        line,
        confidence: inTest ? Math.round(rule.confidence * 0.6) : rule.confidence,
        explanation: `A value matching "${rule.name}" is committed at this location (${maskSecret(value)}). `
          + (web
            ? 'Firebase web API keys are public identifiers, but an unrestricted Google key can be used against billable APIs.'
            : 'Anyone with access to the repository or its history can use it.'),
        recommendation: web
          ? 'Restrict the key by API and HTTP referrer in Google Cloud Console, and rely on security rules for access control.'
          : 'Revoke and rotate this credential now, remove it from git history, and load the new value from an environment variable or secret manager.',
        source: 'secrets',
        fix: null,
      });
    }
  }
  return findings;
}

/** Replace secret values before any text leaves this machine or is returned to a client. */
export function redactSecrets(file: SourceFile): SourceFile {
  let content = file.content;
  for (const hit of findHits(file).sort((a, b) => b.index - a.index)) {
    content = `${content.slice(0, hit.index)}[REDACTED_SECRET]${content.slice(hit.index + hit.value.length)}`;
  }
  // Key bodies follow the header; keep the line count so locations stay accurate.
  content = content.replace(/(\[REDACTED_SECRET\])([\s\S]{1,10000}?)(-----END [A-Z ]*PRIVATE KEY)/g,
    (_m, head: string, body: string, end: string) => head + body.replace(/[^\n]+/g, '[REDACTED]') + end);
  return { path: file.path, content };
}
