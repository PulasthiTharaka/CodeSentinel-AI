import type { Finding, ScanDetails } from '../types';
import { plural } from './format';
import { isUnresolved, statusOf } from './scoring';

export const EDITIONS = ['2025', '2021'] as const;
export type Edition = (typeof EDITIONS)[number];
interface Category { id: string; name: string; checks: string; cwes: readonly number[] }

/** Weakness lists follow the OWASP mapping. Numbers after the bar are ours, for weaknesses OWASP does not place. */
const OWASP_2025: Category[] = [
  { id: 'A01', name: 'Broken Access Control', checks: 'Routes without sign-in or ownership checks, open database rules, path traversal, open redirects, server requests to addresses chosen by the caller', cwes: [22, 23, 36, 59, 61, 65, 200, 201, 219, 276, 281, 282, 283, 284, 285, 352, 359, 377, 379, 402, 424, 425, 441, 497, 538, 540, 548, 552, 566, 601, 615, 639, 668, 732, 749, 862, 863, 918, 922, 1275, /* | */ 1220] },
  { id: 'A02', name: 'Security Misconfiguration', checks: 'Open CORS, unsafe cookies, missing security headers, debug mode, default secrets', cwes: [5, 11, 13, 15, 16, 260, 315, 489, 526, 547, 611, 614, 776, 942, 1004, 1174, /* | */ 1188] },
  { id: 'A03', name: 'Software Supply Chain Failures', checks: 'Known vulnerabilities, invented packages, loose versions, deprecated packages, risky install scripts', cwes: [447, 1035, 1104, 1329, 1357, 1395, /* | */ 937] },
  { id: 'A04', name: 'Cryptographic Failures', checks: 'Weak hashes, predictable tokens, unverified JWTs, plain HTTP', cwes: [261, 296, 319, 320, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 332, 334, 335, 336, 337, 338, 340, 342, 347, 523, 757, 759, 760, 780, 916, 1240, 1241] },
  { id: 'A05', name: 'Injection', checks: 'SQL, NoSQL, shell and code injection, cross-site scripting, unchecked input', cwes: [20, 74, 76, 77, 78, 79, 80, 83, 86, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 103, 104, 112, 113, 114, 115, 116, 129, 159, 470, 493, 500, 564, 610, 643, 644, 917, /* | */ 943, 1336, 1427] },
  { id: 'A06', name: 'Insecure Design', checks: 'Prices and roles trusted from the browser, negative amounts, double submits, unsafe uploads, clickjacking', cwes: [73, 183, 256, 266, 269, 286, 311, 312, 313, 316, 362, 382, 419, 434, 436, 444, 451, 454, 472, 501, 522, 525, 539, 598, 602, 628, 642, 646, 653, 656, 657, 676, 693, 799, 807, 841, 1021, 1022, 1125, /* | */ 257, 662, 770, 835, 837, 840, 1173, 1177, 1284, 1322] },
  { id: 'A07', name: 'Authentication Failures', checks: 'Hardcoded passwords and keys, missing login limits, disabled TLS checks', cwes: [258, 259, 287, 288, 289, 290, 291, 293, 294, 295, 297, 298, 299, 300, 302, 303, 304, 305, 306, 307, 308, 309, 346, 350, 384, 521, 613, 620, 640, 798, 940, 941, 1390, 1391, 1392, 1393, /* | */ 255] },
  { id: 'A08', name: 'Software or Data Integrity Failures', checks: 'Unsafe deserialization, code from unchecked sources, whole request bodies saved', cwes: [345, 353, 426, 427, 494, 502, 506, 509, 565, 784, 829, 830, 915, 926, /* | */ 1321] },
  { id: 'A09', name: 'Security Logging and Alerting Failures', checks: 'Secrets in logs, missing or misleading log entries', cwes: [117, 221, 223, 532, 778] },
  { id: 'A10', name: 'Mishandling of Exceptional Conditions', checks: 'Swallowed errors, error details shown to visitors, failures that leave access open', cwes: [209, 215, 234, 235, 248, 252, 274, 280, 369, 390, 391, 394, 396, 397, 460, 476, 478, 484, 550, 636, 703, 754, 755, 756, /* | */ 393] },
];

const OWASP_2021: Category[] = [
  { id: 'A01', name: 'Broken Access Control', checks: 'Routes without sign-in or ownership checks, open database rules, path traversal, open redirects', cwes: [22, 23, 200, 201, 219, 276, 284, 285, 352, 359, 377, 402, 425, 441, 497, 538, 540, 548, 552, 566, 601, 639, 668, 732, 862, 863, 922, 1275, 1220] },
  { id: 'A02', name: 'Cryptographic Failures', checks: 'Weak hashes, predictable tokens, unverified JWTs, plain HTTP', cwes: [261, 296, 319, 321, 326, 327, 328, 330, 331, 335, 338, 340, 347, 523, 757, 759, 760, 916] },
  { id: 'A03', name: 'Injection', checks: 'SQL, NoSQL, shell and code injection, cross-site scripting, unchecked input', cwes: [20, 74, 77, 78, 79, 80, 88, 89, 90, 91, 93, 94, 95, 96, 98, 113, 116, 470, 564, 610, 643, 917, 943, 1336, 1427] },
  { id: 'A04', name: 'Insecure Design', checks: 'Prices and roles trusted from the browser, negative amounts, double submits, unsafe uploads', cwes: [73, 183, 209, 256, 257, 266, 269, 311, 312, 362, 434, 444, 501, 522, 525, 598, 602, 656, 657, 662, 770, 799, 807, 835, 837, 840, 841, 1021, 1173, 1177, 1284, 1322] },
  { id: 'A05', name: 'Security Misconfiguration', checks: 'Open CORS, unsafe cookies, missing security headers, debug mode, default secrets', cwes: [16, 260, 315, 489, 526, 547, 611, 614, 693, 756, 776, 942, 1004, 1174, 1188] },
  { id: 'A06', name: 'Vulnerable and Outdated Components', checks: 'Known vulnerabilities, deprecated packages', cwes: [937, 1035, 1104, 1395] },
  { id: 'A07', name: 'Identification and Authentication Failures', checks: 'Hardcoded passwords and keys, missing login limits, disabled TLS checks', cwes: [255, 259, 287, 288, 290, 294, 295, 297, 306, 307, 346, 384, 521, 613, 620, 640, 798, 940] },
  { id: 'A08', name: 'Software and Data Integrity Failures', checks: 'Invented packages, loose versions, risky install scripts, unsafe deserialization, whole request bodies saved', cwes: [345, 353, 426, 494, 502, 506, 565, 829, 830, 915, 1321, 1357] },
  { id: 'A09', name: 'Security Logging and Monitoring Failures', checks: 'Secrets in logs, errors that leave no trace', cwes: [117, 223, 390, 391, 393, 532, 755, 778] },
  { id: 'A10', name: 'Server-Side Request Forgery', checks: 'Server requests to addresses chosen by the caller', cwes: [918] },
];
export const OWASP: Record<Edition, Category[]> = { 2025: OWASP_2025, 2021: OWASP_2021 };
const COMPONENTS: Record<Edition, string> = { 2025: 'A03', 2021: 'A06' };
const CONFIGURATION: Record<Edition, string> = { 2025: 'A02', 2021: 'A05' };

export type OwaspStatus = 'Pass' | 'Warning' | 'Fail' | 'Not checked';
export interface OwaspRow { id: string; name: string; checks: string; status: OwaspStatus; findings: Finding[]; resolved: number; /** Reason for the status, in words. */ why: string }

const index = (list: Category[]) => new Map(list.flatMap((c) => c.cwes.map((n) => [n, c.id] as const)));
const BY_CWE: Record<Edition, Map<number, string>> = { 2025: index(OWASP_2025), 2021: index(OWASP_2021) };

export function owaspOf(f: Pick<Finding, 'cwe' | 'category' | 'source'> & { title?: string }, edition: Edition = '2025'): string | null {
  // A vulnerable package is a component problem, whatever weakness its advisory names.
  if (f.source === 'npm-audit') return COMPONENTS[edition];
  // Everything about how packages are chosen is one category since 2025. A license is not a security weakness.
  if ((f.source === 'supply-chain' || f.source === 'registry-check') && f.cwe && edition === '2025') return COMPONENTS[edition];
  // A missing header or a shown version is a setting of the server.
  if (f.source === 'dast' && /^(?:Header missing|Headers show)/.test(f.title ?? '')) return CONFIGURATION[edition];
  return (f.cwe && BY_CWE[edition].get(Number(f.cwe.replace(/\D/g, '')))) || null;
}

/** Follows triage: fixing or ignoring a finding updates its category. */
export function owaspMatrix(d: ScanDetails, edition: Edition = '2025'): OwaspRow[] {
  const audited = d.engines.some((e) => e.id === 'npm-audit' && (e.state === 'ok' || e.state === 'partial'));
  return OWASP[edition].map(({ id, name, checks }) => {
    const all = d.findings.filter((f) => owaspOf(f, edition) === id);
    const findings = all.filter((f) => isUnresolved(statusOf(f, d.findingStatus)));
    const serious = findings.filter((f) => (f.severity === 'Critical' || f.severity === 'High') && f.confidence >= 60);
    const resolved = all.length - findings.length;
    const status: OwaspStatus = serious.length ? 'Fail' : findings.length ? 'Warning' : id === COMPONENTS[edition] && !audited ? 'Not checked' : 'Pass';
    const settled = resolved ? ` ${plural(resolved, 'finding was', 'findings were')} marked as fixed or ignored.` : '';
    const why = {
      Fail: `Fails because of ${plural(serious.length, 'unresolved critical or high finding')}. The worst is "${serious[0]?.title}" in ${serious[0]?.file}.`,
      Warning: `${plural(findings.length, 'unresolved finding')}, but none that is critical or high and likely to be right.${settled}`,
      Pass: `The checks for this category found nothing open in ${plural(d.fileStats.scanned, 'file')}.${settled}`,
      'Not checked': 'The known vulnerabilities of your packages could not be looked up, because npm audit did not run.',
    }[status];
    return { id, name, checks, status, findings, resolved, why };
  });
}
