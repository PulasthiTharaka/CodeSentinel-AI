import { builtinModules } from 'node:module';
import path from 'node:path';
import { mapLimit } from '../utils/concurrency.js';
import { lineFinder, maskComments, maskStrings } from '../utils/sourceText.js';
import type { SourceFile } from './fileFilter.js';
import { finding } from './rule.js';
import type { RawFinding } from './secretScanner.js';

const JS = /\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/i;
const NAME = /^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/;
/** Provided by the runtime or editor, not by package.json. */
const PROVIDED = new Set([...builtinModules, 'bun', 'electron', 'vscode', 'deno']);
const MAX_PACKAGES = 30;

export interface UndeclaredImport { name: string; finding: RawFinding }

/** Packages that source files import but no package.json above them declares. */
export function undeclaredImports(files: SourceFile[]): UndeclaredImport[] {
  const manifests = new Map<string, Set<string>>();
  const workspace = new Set<string>();
  const aliases: string[] = [];
  let baseUrl = false;
  for (const f of files) {
    const base = path.posix.basename(f.path);
    if (base === 'package.json') {
      try {
        const pkg = JSON.parse(f.content) as Record<string, unknown>;
        const names = ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'].flatMap((k) => Object.keys((pkg[k] as object | undefined) ?? {}));
        manifests.set(path.posix.dirname(f.path), new Set(names));
        if (typeof pkg.name === 'string') workspace.add(pkg.name);
      } catch { /* The dependency audit reports invalid files. */ }
    } else if (/^[tj]sconfig.*\.json$/.test(base)) {
      baseUrl ||= /"baseUrl"\s*:/.test(f.content);
      const paths = f.content.match(/"paths"\s*:\s*\{([^}]{0,5000})\}/)?.[1] ?? '';
      for (const m of paths.matchAll(/"([^"]+)"\s*:/g)) aliases.push(m[1]!.replace(/\*$/, ''));
    } else if (/^(?:vite|webpack|rollup|next|nuxt|astro|metro|babel|craco)\.config\.|^\.?babel/.test(base)) {
      for (const m of f.content.matchAll(/["']?([@~\w/-]+)["']?\s*:\s*(?:path\.|resolve\(|fileURLToPath|new URL|["']\.{0,2}\/)|\bfind\s*:\s*["']([^"']+)["']/g)) aliases.push((m[1] ?? m[2])!);
    }
  }
  if (!manifests.size) return [];
  /** With baseUrl, folders and files can be imported by name. */
  const local = new Set(baseUrl ? files.flatMap((f) => f.path.replace(/\.\w+$/, '').split('/')) : []);

  const found = new Map<string, { file: string; line: number; files: Set<string> }>();
  for (const f of files) {
    if (!JS.test(f.path)) continue;
    const declared: Set<string>[] = [];
    for (let dir = path.posix.dirname(f.path); ; dir = path.posix.dirname(dir)) {
      const m = manifests.get(dir);
      if (m) declared.push(m);
      if (dir === '.' || dir === '/') break;
    }
    if (!declared.length) continue;
    const code = maskComments(f.path, f.content);
    const imports = [...code.matchAll(/\b(import|export)\s+(type\s+)?(?:[\w$*{}\s,]{1,800}\sfrom\s*|(?=["']))["']([^"'\n]{1,200})["']|\b(require|import)\(\s*["']([^"'\n]{1,200})["']\s*\)/g)];
    if (!imports.length) continue;
    const bare = maskStrings(code);
    const lineOf = lineFinder(f.content);
    for (const m of imports) {
      const spec = m[3] ?? m[5]!;
      // Blank here means the text sits inside a string, such as a code sample.
      if (bare[m.index] === ' ' || /^[./~#$@]\/|^[.~#$]|:|^@\//.test(spec)) continue;
      const parts = spec.split('/');
      const name = spec.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0]!;
      if (!NAME.test(name) || PROVIDED.has(name) || workspace.has(name) || aliases.some((a) => a && spec.startsWith(a)) || local.has(parts[0]!)) continue;
      const types = `@types/${name.replace(/^@/, '').replace('/', '__')}`;
      if (declared.some((d) => d.has(name) || (m[2] && d.has(types)))) continue;
      const hit = found.get(name);
      if (hit) hit.files.add(f.path);
      else if (found.size < MAX_PACKAGES) found.set(name, { file: f.path, line: lineOf(m.index), files: new Set([f.path]) });
    }
  }
  return [...found].map(([name, { file, line, files: used }]) => ({
    name,
    finding: finding({
      title: `Package "${name}" is imported but not in package.json`, severity: 'High', category: 'AI-Generated Smells', cwe: 'CWE-1357', confidence: 82,
      explanation: `${used.size === 1 ? 'One file imports' : `${used.size} files import`} this package, but no package.json declares it. A clean install will fail, or will use whichever copy another package happens to bring in.`,
      recommendation: 'Check that this is the package you mean, then add it with npm install. If it was invented, replace the import.',
    }, file, line),
  }));
}

/** Ask npm which undeclared names exist at all. An unanswered request changes nothing. */
export async function confirmImports(list: UndeclaredImport[], exists: (name: string) => Promise<boolean | null>): Promise<RawFinding[]> {
  const known = await mapLimit(list, 12, (u) => exists(u.name));
  return list.map(({ name, finding: f }, i) => {
    if (known[i] !== false) return f;
    const scoped = name.startsWith('@');
    return {
      ...f, title: `Imported package "${name}" does not exist on npm`, severity: scoped ? 'High' : 'Critical', confidence: scoped ? 60 : 93, source: 'registry-check',
      explanation: scoped ? 'The package is not public and not in package.json. It may be private to your organization, or an AI assistant may have invented it.'
        : 'AI assistants sometimes invent package names. The import fails today, and anyone could register the name and have their code run on your next install.',
      recommendation: 'Find the real package for this job, and correct the import.',
    };
  });
}
