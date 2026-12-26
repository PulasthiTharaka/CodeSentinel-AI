import path from 'node:path';
import type { AiCoverage, EngineStatus, Finding, LanguageStat, ProjectReport, SupplyChainReport } from '../types.js';
import { isAuditable, type SkipLog, type SourceFile } from './fileFilter.js';
import type { ModuleMap } from './modules.js';
import type { ProjectGraph } from './projectGraph.js';
import { rulesFor } from './staticRules.js';

/** Describes the project as a whole: its parts, its stack, and exactly what was covered. */
const PACKAGES: [dep: RegExp, label: string, side?: 'frontend' | 'backend'][] = [
  [/^next$/, 'Next.js', 'frontend'], [/^nuxt$/, 'Nuxt', 'frontend'], [/^react-native$/, 'React Native', 'frontend'], [/^react$/, 'React', 'frontend'], [/^vue$/, 'Vue', 'frontend'],
  [/^svelte$/, 'Svelte', 'frontend'], [/^@angular\/core$/, 'Angular', 'frontend'], [/^vite$/, 'Vite'], [/^tailwindcss$/, 'Tailwind CSS'],
  [/^express$/, 'Express', 'backend'], [/^fastify$/, 'Fastify', 'backend'], [/^koa$/, 'Koa', 'backend'], [/^hono$/, 'Hono', 'backend'], [/^@nestjs\/core$/, 'NestJS', 'backend'],
  [/^firebase$/, 'Firebase'], [/^firebase-(?:admin|functions)$/, 'Firebase Admin', 'backend'], [/^(?:@prisma\/client|prisma)$/, 'Prisma'], [/^mongoose$|^mongodb$/, 'MongoDB'],
  [/^pg$|^postgres$/, 'PostgreSQL'], [/^mysql2?$/, 'MySQL'], [/^(?:better-)?sqlite3$/, 'SQLite'], [/^sequelize$/, 'Sequelize'], [/^typeorm$/, 'TypeORM'], [/^drizzle-orm$/, 'Drizzle'],
  [/^@supabase\/supabase-js$/, 'Supabase'], [/^(?:io)?redis$/, 'Redis'], [/^stripe$|^@stripe\//, 'Stripe'], [/^graphql$/, 'GraphQL'], [/^typescript$/, 'TypeScript'],
];

const LANGUAGES: Record<string, string> = {
  ts: 'TypeScript', tsx: 'TypeScript', mts: 'TypeScript', cts: 'TypeScript', js: 'JavaScript', jsx: 'JavaScript', mjs: 'JavaScript', cjs: 'JavaScript', vue: 'Vue', svelte: 'Svelte', astro: 'Astro',
  html: 'HTML', htm: 'HTML', py: 'Python', php: 'PHP', rb: 'Ruby', java: 'Java', kt: 'Kotlin', kts: 'Kotlin', go: 'Go', rs: 'Rust', cs: 'C#', cshtml: 'C#', razor: 'C#', swift: 'Swift', dart: 'Dart', scala: 'Scala',
  c: 'C and C++', h: 'C and C++', cpp: 'C and C++', hpp: 'C and C++', sql: 'SQL', prisma: 'Prisma', graphql: 'GraphQL', gql: 'GraphQL', rules: 'Firebase rules', json: 'JSON', yml: 'YAML', yaml: 'YAML', md: 'Markdown', sh: 'Shell', bash: 'Shell', ps1: 'PowerShell',
};

const languageOf = (file: string): string => LANGUAGES[path.posix.extname(file).slice(1).toLowerCase()] ?? 'Other text';

export function languagesOf(files: SourceFile[], findings: Finding[] = []): LanguageStat[] {
  const found = new Map<string, LanguageStat>();
  for (const f of files) {
    const name = languageOf(f.path);
    const stat = found.get(name) ?? { name, files: 0, lines: 0, findings: 0, rules: isAuditable(f) ? rulesFor(f.path) : 0 };
    if (isAuditable(f)) stat.rules = Math.max(stat.rules ?? 0, rulesFor(f.path));
    stat.files++;
    stat.lines += f.content.split('\n').length;
    found.set(name, stat);
  }
  const known = new Set(files.map((f) => f.path));
  for (const f of findings) { const stat = known.has(f.file) ? found.get(languageOf(f.file)) : undefined; if (stat) stat.findings = (stat.findings ?? 0) + 1; }
  return [...found.values()].sort((a, b) => b.lines - a.lines);
}

interface Part { path: string; kind: string; stack: string[] }

export function detectStack(files: SourceFile[]): { structure: string; stack: string[]; parts: Part[] } {
  const parts: Part[] = [];
  let workspaces = files.some((f) => /^(?:pnpm-workspace\.yaml|lerna\.json|turbo\.json|nx\.json)$/.test(f.path));
  for (const f of files) {
    const base = path.posix.basename(f.path);
    const dir = path.posix.dirname(f.path) === '.' ? '(root)' : path.posix.dirname(f.path);
    if (base === 'package.json') {
      let pkg: Record<string, unknown>;
      try { pkg = JSON.parse(f.content) as Record<string, unknown>; } catch { continue; }
      if (!pkg || typeof pkg !== 'object') continue;
      if (pkg.workspaces) workspaces = true;
      const names = Object.keys({ ...(pkg.dependencies as object), ...(pkg.devDependencies as object) });
      const hits = PACKAGES.filter(([re]) => names.some((n) => re.test(n)));
      const front = hits.some((h) => h[2] === 'frontend');
      const back = hits.some((h) => h[2] === 'backend');
      if (!hits.length && dir === '(root)') continue;
      parts.push({ path: dir, kind: front && back ? 'Full-stack app' : front ? 'Frontend' : back ? 'Backend' : 'Package', stack: [...(back && !front ? ['Node.js'] : []), ...hits.map((h) => h[1])] });
    } else if (base === 'composer.json') parts.push({ path: dir, kind: 'Backend', stack: ['PHP', ...(/laravel\/framework/.test(f.content) ? ['Laravel'] : /symfony\//.test(f.content) ? ['Symfony'] : [])] });
    else if (/^(?:requirements\.txt|pyproject\.toml|pipfile)$/i.test(base)) parts.push({ path: dir, kind: 'Backend', stack: ['Python', ...(['Django', 'Flask', 'FastAPI'].filter((n) => new RegExp(`\\b${n}\\b`, 'i').test(f.content)))] });
    else if (base.endsWith('.csproj')) parts.push({ path: dir, kind: 'Backend', stack: ['.NET', ...(/Microsoft\.NET\.Sdk\.Web|AspNetCore/.test(f.content) ? ['ASP.NET Core'] : [])] });
    else if (/^(?:pom\.xml|build\.gradle(?:\.kts)?)$/.test(base)) parts.push({ path: dir, kind: 'Backend', stack: ['Java', ...(/spring-boot/.test(f.content) ? ['Spring Boot'] : [])] });
    else if (base === 'go.mod') parts.push({ path: dir, kind: 'Backend', stack: ['Go'] });
  }
  // One row per folder, even when it has both requirements.txt and pyproject.toml.
  const merged = new Map<string, Part>();
  for (const p of parts) {
    const seen = merged.get(p.path);
    if (seen) { seen.stack = [...new Set([...seen.stack, ...p.stack])]; if (seen.kind !== p.kind) seen.kind = 'Full-stack app'; } else merged.set(p.path, p);
  }
  const list = [...merged.values()].sort((a, b) => a.path.localeCompare(b.path));
  const has = (re: RegExp) => files.some((f) => re.test(f.path));
  const extra = [
    ...(has(/(?:^|\/)firebase\.json$|firestore\.rules$/) ? ['Firebase'] : []), ...(files.some((f) => f.path.endsWith('.rules') && f.content.includes('cloud.firestore')) ? ['Firestore'] : []),
    ...(has(/\.sql$/) ? ['SQL'] : []), ...(has(/\.php$/) ? ['PHP'] : []), ...(has(/\.py$/) ? ['Python'] : []), ...(has(/\.cs$/) ? ['.NET'] : []), ...(has(/(?:^|\/)dockerfile$/i) ? ['Docker'] : []),
  ];
  const kinds = new Set(list.map((p) => p.kind));
  const structure = workspaces && list.length > 1 ? 'Monorepo' : kinds.has('Full-stack app') ? 'Full-stack app' : kinds.has('Frontend') && kinds.has('Backend') ? 'Frontend and backend'
    : list.filter((p) => p.kind !== 'Package').length > 1 ? 'Several apps' : kinds.has('Frontend') ? 'Frontend app' : kinds.has('Backend') ? 'Backend service' : 'Source files';
  return { structure, stack: [...new Set([...list.flatMap((p) => p.stack), ...extra])].slice(0, 30), parts: list.slice(0, 40) };
}

const count = (n: number) => n.toLocaleString('en');

export function coverageStatement(scanned: number, total: number, ai: AiCoverage | null, label: string | null): string {
  const first = `${count(scanned)}/${count(total)} source files statically scanned`;
  if (!ai || !label) return `${first}; no files sent to an AI service.`;
  const others = ai.audited - ai.highRiskAudited;
  return `${first}; ${count(ai.highRiskAudited)}/${count(ai.highRisk)} high-risk files${others ? ` and ${count(others)} other files` : ''} deep-audited by ${label}.`;
}

export function projectReport(files: SourceFile[], skipped: SkipLog, map: ModuleMap, graph: ProjectGraph, ai: AiCoverage | null, aiLabel: string | null, findings: Finding[] = [], supplyChain: SupplyChainReport | null = null): ProjectReport {
  const sourceFiles = files.filter(isAuditable).length;
  return {
    ...detectStack(files),
    coverage: {
      found: files.length + skipped.files, scanned: files.length, sourceFiles, skipped: skipped.list().slice(0, 40), languages: languagesOf(files, findings).slice(0, 25), ai,
      statement: coverageStatement(sourceFiles, sourceFiles + skipped.missedSource, ai, aiLabel),
    },
    modules: map.modules, folders: map.folders, links: {
      ...graph.links, items: graph.links.items.map((l) => ({ ...l, module: map.of(l.file) })),
      collections: graph.links.collections.map(({ modules, ...c }) => ({ ...c, ...(modules ? { modules: [...new Set(modules.map((f) => map.of(f)))].slice(0, 10) } : {}) })),
    },
    ...(supplyChain ? { supplyChain } : {}),
  };
}

export function graphStatus(graph: ProjectGraph): EngineStatus {
  const { apiCalls, matched } = graph.links;
  const calls = apiCalls ? `${matched} of ${apiCalls} API calls match a route.` : 'No API calls to a backend in this project were found.';
  return { id: 'graph', label: 'Cross-file analysis', state: 'ok', message: `${graph.findings.length} results. ${calls}` };
}
