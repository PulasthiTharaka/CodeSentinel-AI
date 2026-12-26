import type { Category, Severity } from '../types.js';
import type { RawFinding } from './secretScanner.js';

/** What every built-in rule states about the problem it finds. */
export interface Meta {
  title: string;
  severity: Severity;
  category: Category;
  cwe: string | null;
  confidence: number;
  explanation: string;
  recommendation: string;
  /** Generic sample of the safe pattern, shown when no exact fix can be derived. */
  example?: string;
}

export function finding({ example, ...meta }: Meta, file: string, line: number, fix: RawFinding['fix'] = null): RawFinding {
  const { title, severity, category, cwe, confidence, explanation, recommendation } = meta;
  return { title, severity, category, cwe, confidence, explanation, recommendation, file, line, source: 'patterns', fix, ...(example ? { exampleFix: example } : {}) };
}

/** Drop quoted text but keep `${...}`, to see which variables a call really uses. */
export const withoutStrings = (s: string): string => s.replace(/"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'/g, '""')
  .replace(/`([^`]*)`/g, (_m, t: string) => (t.match(/\$\{[^}]*\}/g) ?? []).join(' '));
