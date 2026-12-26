import path from 'node:path';

const ENDINGS = ['', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.vue', '.svelte', '/index.ts', '/index.tsx', '/index.js', '/index.jsx'];
const escape = (s: string) => s.replace(/\$/g, '\\$&');

/** Project file that an import refers to, or null for packages and unknown aliases. */
export function resolveImport(from: string, spec: string, paths: ReadonlySet<string>): string | null {
  const bases: string[] = [];
  if (spec.startsWith('.')) bases.push(path.posix.join(path.posix.dirname(from), spec));
  else if (/^[@~]\//.test(spec)) {
    // The usual aliases for the source folder of the package that holds the file.
    for (let dir = path.posix.dirname(from); ; dir = path.posix.dirname(dir)) {
      bases.push(path.posix.join(dir, 'src', spec.slice(2)), path.posix.join(dir, spec.slice(2)));
      if (dir === '.' || dir === '/') break;
    }
  }
  for (const base of bases) {
    // TypeScript sources import each other with a .js ending.
    for (const stem of new Set([base, base.replace(/\.[cm]?jsx?$/, '')])) {
      const hit = ENDINGS.map((e) => stem + e).find((p) => paths.has(p));
      if (hit) return hit;
    }
  }
  return null;
}

/** Where a name in this file comes from: the import path, and the name it has there. */
export function importOf(code: string, name: string): { spec: string; exported: string | null } | null {
  const id = escape(name);
  const named = code.match(new RegExp(`(?:import\\s+(?:type\\s+)?(?:[\\w$]+\\s*,\\s*)?\\{([^}]*\\b${id}\\b[^}]*)\\}\\s*from\\s*|(?:const|let|var)\\s+\\{([^}]*\\b${id}\\b[^}]*)\\}\\s*=\\s*require\\(\\s*)["']([^"']+)["']`));
  if (named) {
    const list = named[1] ?? named[2]!;
    return { spec: named[3]!, exported: list.match(new RegExp(`([\\w$]+)\\s*(?:\\bas\\b|:)\\s*${id}\\b`))?.[1] ?? name };
  }
  const whole = code.match(new RegExp(`(?:import\\s+(?:\\*\\s+as\\s+)?${id}\\b(?:\\s*,\\s*\\{[^}]*\\})?\\s*from\\s*|(?:const|let|var)\\s+${id}\\s*=\\s*require\\(\\s*)["']([^"']+)["']`));
  return whole ? { spec: whole[1]!, exported: null } : null;
}
