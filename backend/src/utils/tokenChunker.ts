import type { SourceFile } from '../services/fileFilter.js';

/** Conservative estimate for code; used only for budgeting, never for billing. */
export const estimateTokens = (text: string): number => Math.ceil(text.length / 3);

export interface ChunkPart {
  path: string;
  startLine: number;
  /** Line-numbered text as sent to the model. */
  text: string;
}
export interface Chunk {
  parts: ChunkPart[];
  tokens: number;
}

const number = (lines: string[], start: number) => lines.map((l, i) => `${start + i}| ${l}`).join('\n');

/** Split one file into line-aligned parts that each fit in `maxTokens`. Parts share `overlap` lines, so a function on a border is not cut in both. */
function splitFile(file: SourceFile, maxTokens: number, overlap: number): ChunkPart[] {
  const lines = file.content.split('\n').map((l) => (l.length > 2000 ? `${l.slice(0, 2000)} /* line truncated */` : l));
  const parts: ChunkPart[] = [];
  let start = 0;
  let size = 0;
  for (let i = 0; i < lines.length; i++) {
    const cost = estimateTokens(`${i + 1}| ${lines[i]}\n`);
    if (size + cost > maxTokens && i > start) {
      parts.push({ path: file.path, startLine: start + 1, text: number(lines.slice(start, i), start + 1) });
      start = Math.max(start + 1, i - overlap);
      size = estimateTokens(number(lines.slice(start, i), start + 1));
      // Very long lines would leave no room for new ones.
      if (size + cost > maxTokens) { start = i; size = 0; }
    }
    size += cost;
  }
  parts.push({ path: file.path, startLine: start + 1, text: number(lines.slice(start), start + 1) });
  return parts;
}

/**
 * Pack files, in priority order, into chunks. Stops at `budget` and reports which
 * files were left out so coverage can be shown to the user.
 */
export function chunkFiles(files: SourceFile[], maxTokens: number, budget: number, overlap = 0): { chunks: Chunk[]; skipped: string[] } {
  const chunks: Chunk[] = [];
  const skipped: string[] = [];
  let current: Chunk = { parts: [], tokens: 0 };
  let used = 0;
  for (const file of files) {
    const parts = splitFile(file, maxTokens, overlap);
    const cost = parts.reduce((n, p) => n + estimateTokens(p.text), 0);
    if (used + cost > budget) {
      skipped.push(file.path);
      continue;
    }
    used += cost;
    for (const part of parts) {
      const tokens = estimateTokens(part.text);
      if (current.parts.length && current.tokens + tokens > maxTokens) {
        chunks.push(current);
        current = { parts: [], tokens: 0 };
      }
      current.parts.push(part);
      current.tokens += tokens;
    }
  }
  if (current.parts.length) chunks.push(current);
  return { chunks, skipped };
}
