import type { Finding, ScanSummary } from '../types';

type Mode = Pick<ScanSummary, 'aiProvider' | 'aiModel'>;

/** One wording for how a scan was made, shared by the pages, Excel and PDF. */
export const scanModeLabel = (s: Mode): string => (s.aiProvider ? `AI: ${s.aiProvider}` : 'Static Only');
export const scanModeDetail = (s: Mode): string =>
  s.aiProvider ? `Static rules plus an AI audit by ${s.aiProvider}${s.aiModel ? ` (${s.aiModel})` : ''}` : 'Built-in rules and dependency checks. No AI was used.';

const SOURCE: Record<Exclude<Finding['source'], 'ai'>, string> = {
  secrets: 'Secret detector', patterns: 'Static rules', gitleaks: 'Gitleaks', 'npm-audit': 'npm audit', 'registry-check': 'npm registry', semgrep: 'Semgrep', 'cross-file': 'Cross-file analysis', 'supply-chain': 'Supply chain check', dast: 'Live app check',
};
export const sourceLabel = (source: Finding['source'], provider: string | null): string => (source === 'ai' ? provider ?? 'AI' : SOURCE[source]);
