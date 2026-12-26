import path from 'node:path';
import type { AreaStat } from '../types.js';
import { LOGIN_ROUTE, type Route } from './routeExtractor.js';
import type { SourceFile } from './fileFilter.js';

/** Words that name a feature, whichever part of the project uses them. */
const FEATURES: [words: RegExp, module: string][] = [
  [/^(?:auth\w*|login|logout|sign(?:in|up|out)|register|registration|passwords?|sessions?|jwt|oauth\d?)$/, 'Auth'],
  [/^(?:admin\w*|backoffice|moderation)$/, 'Admin'],
  [/^(?:dashboards?|analytics|reports?|statistics|stats|metrics|overview)$/, 'Dashboard'],
  [/^(?:payments?|checkout|billing|invoices?|subscriptions?|refunds?|charges?|stripe|paypal|wallets?|payouts?)$/, 'Payments'],
  [/^(?:orders?|carts?|baskets?|purchases?)$/, 'Orders'],
  [/^(?:products?|catalog(?:ue)?|inventory|categor(?:y|ies)|stock)$/, 'Products'],
  [/^(?:users?|profiles?|accounts?|customers?|members?|me)$/, 'Users'],
  [/^(?:messages?|messaging|chats?|notifications?|emails?|mailer|comments?)$/, 'Messages'],
  [/^(?:uploads?|media|attachments?)$/, 'Files'],
  [/^(?:bookings?|reservations?|appointments?|calendar)$/, 'Bookings'],
  [/^(?:settings?|preferences)$/, 'Settings'],
];
const feature = (word: string) => FEATURES.find(([re]) => re.test(word))?.[1];
const split = (s: string) => s.replace(/([a-z\d])([A-Z])/g, '$1 $2').replace(/[^A-Za-z\d]+/g, ' ').trim();
const capital = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
const singular = (s: string) => s.replace(/ies$/, 'y').replace(/s$/, '');

/** Feature a route belongs to: administration and sign-in first, then its first real segment. */
export function routeModule(route: string, method = 'GET'): string {
  const parts = route.split('/').filter((s) => s && !s.startsWith(':') && !/^(?:api|v\d+|rest)$/i.test(s));
  const words = parts.map((p) => p.toLowerCase().replace(/[-_]/g, ''));
  if (words.some((w) => /^admin/.test(w))) return 'Admin';
  if (LOGIN_ROUTE.test(route) || words.some((w) => feature(w) === 'Auth')) return 'Auth';
  const first = parts[0];
  if (!first) return method === 'PAGE' ? 'Home' : 'General';
  return feature(words[0]!) ?? split(first).split(' ').map((w) => feature(w.toLowerCase())).find(Boolean) ?? capital(split(first));
}

/** The project's own name for a module that an AI described in other words, such as "User accounts" for "Users". */
export function matchModule(name: string, known: ReadonlySet<string>): string {
  const same = [...known].find((k) => k.toLowerCase() === name.trim().toLowerCase());
  if (same) return same;
  for (const w of split(name).toLowerCase().split(' ')) {
    const hit = [...known].find((k) => k === feature(w) || singular(k.toLowerCase()) === singular(w));
    if (hit) return hit;
  }
  return capital(name.trim().slice(0, 60)) || 'General';
}

const SHARED: [dirs: RegExp, module: string][] = [
  [/(?:^|\/)(?:components|ui|layouts?|styles|theme|widgets)\//i, 'Shared interface'],
  [/(?:^|\/)(?:utils?|lib|libs|helpers|hooks|services|common|shared|types|middlewares?|config|core|constants|store|context)\//i, 'Shared code'],
];

function fileModule(file: string, known: Map<string, string>): string {
  const base = path.posix.basename(file);
  if (/\.(?:rules|sql|prisma)$|(?:^|\/)(?:migrations?|seeds?)\//i.test(file) || /^(?:schema|db|database)\.\w+$/i.test(base)) return 'Database';
  if (/\.(?:md|txt)$/i.test(base) && base !== 'requirements.txt') return 'Documentation';
  if (/(?:^|\/)(?:tests?|__tests__|e2e|cypress)\/|\.(?:test|spec)\./i.test(file)) return 'Tests';
  if (/\.(?:json|ya?ml|toml|ini|conf|xml|properties|config|tfvars|tf|csproj)$|\.config\.\w+$|^\.|^(?:dockerfile|makefile|procfile|jenkinsfile|gemfile|requirements\.txt)/i.test(base)) return 'Configuration';
  const dirs = file.split('/').slice(0, -1);
  const area = dirs.findIndex((d) => /^(?:features|modules|domains)$/i.test(d));
  const names = [split(base.replace(/\.\w+$/, '')), ...(area >= 0 && dirs[area + 1] ? [split(dirs[area + 1]!)] : []), ...dirs.slice(-2).reverse().map(split)];
  for (const name of names) {
    const words = name.toLowerCase().split(' ');
    if (words.some((w) => /^admin/.test(w))) return 'Admin';
    const hit = words.map((w) => feature(w) ?? known.get(singular(w))).find(Boolean);
    if (hit) return hit;
  }
  if (area >= 0 && dirs[area + 1]) return capital(split(dirs[area + 1]!));
  return SHARED.find(([re]) => re.test(`${dirs.join('/')}/`))?.[1] ?? 'App core';
}

/** Folder shown in reports: deep enough to tell the parts of a monorepo apart, not one row per directory. */
export function folderOf(file: string): string {
  const dirs = file.split('/').slice(0, -1);
  if (!dirs.length) return '(root)';
  let depth = 2;
  if (/^(?:packages|apps|services|libs)$/.test(dirs[0]!)) depth = dirs[2] === 'src' ? 4 : 3;
  else if (dirs[1] === 'src') depth = 3;
  return dirs.slice(0, depth).join('/');
}

export interface ModuleMap {
  of: (file: string) => string;
  modules: AreaStat[];
  folders: AreaStat[];
}
const MAX_AREAS = 60;

export function mapModules(files: SourceFile[], routes: Route[]): ModuleMap {
  const known = new Map<string, string>();
  const byFile = new Map<string, Map<string, number>>();
  for (const r of routes) {
    const name = routeModule(r.path, r.method);
    if (!['Home', 'General'].includes(name)) for (const w of name.toLowerCase().split(' ')) if (w.length > 3) known.set(singular(w), name);
    // A page list such as App.tsx names every feature, so only API files take the module of their routes.
    if (r.method === 'PAGE') continue;
    const counts = byFile.get(r.file) ?? new Map<string, number>();
    byFile.set(r.file, counts.set(name, (counts.get(name) ?? 0) + 1));
  }
  const assigned = new Map<string, string>();
  for (const f of files) {
    const counts = [...(byFile.get(f.path) ?? [])].sort((a, b) => b[1] - a[1]);
    const total = counts.reduce((n, [, c]) => n + c, 0);
    assigned.set(f.path, counts[0] && counts[0][1] * 2 > total && counts[0][0] !== 'General' ? counts[0][0] : fileModule(f.path, known));
  }
  const tally = (nameOf: (file: string) => string): AreaStat[] => {
    const stats = new Map<string, AreaStat>();
    for (const f of files) {
      const name = nameOf(f.path);
      const s = stats.get(name) ?? { name, files: 0, lines: 0 };
      s.files++;
      s.lines += f.content.split('\n').length;
      stats.set(name, s);
    }
    return [...stats.values()].sort((a, b) => b.lines - a.lines);
  };
  const of = (file: string) => assigned.get(file) ?? fileModule(file, known);
  const modules = tally(of);
  // Features that exist only as routes, such as pages listed in one file, still get a row.
  for (const r of routes) {
    const name = routeModule(r.path, r.method);
    if (!modules.some((m) => m.name === name)) modules.push({ name, files: 0, lines: 0 });
  }
  return { of, modules: modules.slice(0, MAX_AREAS), folders: tally(folderOf).slice(0, MAX_AREAS) };
}
