import type { FullScan, Severity } from '../types';
import { keyed } from './scanDiff';
import { sourceLabel } from './scanMode';
import { DISPUTE, awaitsDecision, statusOf } from './scoring';

const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = { Critical: 'error', High: 'error', Medium: 'warning', Low: 'note', Info: 'note' };
/** GitHub turns this number into its own severity. */
const SCORE: Record<Severity, string> = { Critical: '9.5', High: '8.0', Medium: '5.5', Low: '2.5', Info: '0.0' };

/** The kind of problem, without the names of packages, cookies and routes in it. */
const kindOf = (title: string) => title.replace(/ on (?:GET|POST|PUT|PATCH|DELETE|PAGE|ALL) \S+$/, '').replace(/"[^"]*"/g, '').replace(/\([^)]*\)/g, '').replace(/^((?!Header missing)[^:]*):.*$/, '$1').replace(/\s+/g, ' ').trim();
const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 80) || 'finding';

/** Stable across scans, so GitHub does not open a second alert when code moves. */
function hash(text: string): string {
  let [a, b] = [0xdeadbeef, 0x41c6ce57];
  for (let i = 0; i < text.length; i++) {
    a = Math.imul(a ^ text.charCodeAt(i), 2654435761);
    b = Math.imul(b ^ text.charCodeAt(i), 1597334677);
  }
  return ((b >>> 0).toString(16) + (a >>> 0).toString(16)).padStart(16, '0');
}

/** SARIF 2.1.0, for GitHub code scanning and the SARIF viewer of VS Code. */
export function buildSarif({ summary: s, details: d }: FullScan) {
  const rules = new Map<string, { id: string; name: string; shortDescription: { text: string }; fullDescription: { text: string }; help: { text: string }; helpUri?: string; defaultConfiguration: { level: 'error' | 'warning' | 'note' }; properties: Record<string, unknown> }>();
  const results = [...keyed(d.findings)].flatMap(([key, f]) => {
    const status = statusOf(f, d.findingStatus);
    if (status === 'Fixed') return [];
    const kind = kindOf(f.title);
    const cwe = f.cwe?.replace(/\D/g, '');
    const ruleId = `${f.source}/${slug(kind)}${cwe ? `/cwe-${cwe}` : ''}`;
    const known = rules.get(ruleId);
    if (!known) {
      rules.set(ruleId, {
        id: ruleId, name: kind.replace(/[^A-Za-z0-9]+(.)?/g, (_m, c: string | undefined) => (c ?? '').toUpperCase()).replace(/^./, (c) => c.toUpperCase()).slice(0, 100) || 'Finding',
        shortDescription: { text: kind || f.title }, fullDescription: { text: f.explanation || f.title }, help: { text: f.recommendation || 'See the description.' },
        ...(cwe ? { helpUri: `https://cwe.mitre.org/data/definitions/${cwe}.html` } : {}), defaultConfiguration: { level: LEVEL[f.severity] },
        properties: { 'security-severity': SCORE[f.severity], precision: f.confidence >= 90 ? 'very-high' : f.confidence >= 75 ? 'high' : f.confidence >= 50 ? 'medium' : 'low', tags: [f.category === 'Security' || f.category === 'Dependencies' || cwe ? 'security' : 'maintainability', ...(cwe ? [`external/cwe/cwe-${cwe.padStart(3, '0')}`] : [])] },
      });
    } else if (Number(SCORE[f.severity]) > Number(known.properties['security-severity'])) known.properties['security-severity'] = SCORE[f.severity];
    const web = /^https?:/.test(f.file);
    return [{
      ruleId, ruleIndex: [...rules.keys()].indexOf(ruleId), level: LEVEL[f.severity],
      message: { text: `${f.title}. ${f.explanation} How to fix: ${f.recommendation}${awaitsDecision(f, d.findingStatus) ? ` ${DISPUTE}: ${f.reviewNote ?? ''}` : ''}`.slice(0, 4000) },
      locations: [{ physicalLocation: { artifactLocation: web ? { uri: f.file } : { uri: f.file.split('/').map(encodeURIComponent).join('/'), uriBaseId: '%SRCROOT%' }, region: { startLine: Math.max(1, f.line) } } }],
      partialFingerprints: { 'codeSentinel/v1': hash(key) },
      ...(status === 'Ignored' ? { suppressions: [{ kind: 'external' as const, status: 'accepted' as const, justification: f.reviewNote ?? 'Marked as ignored in CodeSentinel AI.' }] } : {}),
      properties: { severity: f.severity, confidence: f.confidence, foundBy: sourceLabel(f.source, s.aiProvider), module: f.module ?? '' },
    }];
  });
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0' as const,
    runs: [{
      tool: { driver: { name: 'CodeSentinel AI', semanticVersion: '1.0.0', rules: [...rules.values()] } },
      automationDetails: { id: 'codesentinel/' }, originalUriBaseIds: { '%SRCROOT%': { description: { text: 'Top folder of the scanned project.' } } },
      columnKind: 'utf16CodeUnits' as const, results,
    }],
  };
}
export const sarifText = (scan: FullScan): string => JSON.stringify(buildSarif(scan), null, 2);
