import type { FullScan } from '../types';
import { apiRoutes, groupName, needsSignIn } from './testPack/shared';

/** More boxes than this cannot be read, so routes are then grouped by module. */
const MAX_ROUTES = 40;

/** Text inside a box. Quotes, brackets and markup would otherwise end the label or start new syntax. */
const label = (s: string): string => `"${s.slice(0, 80).replace(/[^\p{L}\p{N} _./:*?=,+-]/gu, (c) => `#${c.codePointAt(0)};`)}"`;

export interface Architecture { source: string; routes: number; grouped: boolean; open: number }

/** Frontend modules, routes, the sign-in check and the data, as a Mermaid flowchart. Null when the scan has nothing to draw. */
export function buildArchitecture({ details: d }: FullScan): Architecture | null {
  const routes = apiRoutes(d.endpoints);
  const links = d.project?.links;
  const collections = links?.collections ?? [];
  if (!routes.length && !collections.length) return null;
  const grouped = routes.length > MAX_ROUTES;
  const ids = new Map<string, string>();
  const id = (kind: string, key: string) => { const k = `${kind}|${key}`; if (!ids.has(k)) ids.set(k, `${kind}${ids.size + 1}`); return ids.get(k)!; };
  const nodes = { ui: new Map<string, string>(), api: new Map<string, string>(), data: new Map<string, string>() };
  const edges = new Set<string>();
  const nameOf = (method: string, path: string) => `${method} ${path}`;
  const boxOf = new Map<string, string>();
  const secured = new Set<string>();
  const unsecured = new Set<string>();
  let open = 0;

  for (const e of routes) {
    const key = nameOf(e.method, e.path);
    const box = grouped ? groupName(e) : key;
    const node = id('R', box);
    boxOf.set(key, node);
    const count = grouped ? routes.filter((r) => groupName(r) === box).length : 0;
    nodes.api.set(node, label(grouped ? `${box}: ${count} ${count === 1 ? 'route' : 'routes'}` : key));
    const wants = needsSignIn(e);
    if (e.authHint) secured.add(node);
    else if (wants) { unsecured.add(node); open++; }
    for (const name of e.data ?? []) {
      const data = id('D', name);
      nodes.data.set(data, label(name));
      // A box with both kinds of routes gets both arrows.
      edges.add(e.authHint ? `AUTH --> ${data}` : wants ? `${node} -. "no sign-in check seen" .-> ${data}` : `${node} --> ${data}`);
    }
  }
  for (const node of secured) edges.add(`${node} --> AUTH`);
  for (const l of links?.items ?? []) {
    const ui = id('U', l.module ?? 'Frontend');
    nodes.ui.set(ui, label(l.module ?? 'Frontend'));
    const target = l.route ? boxOf.get(l.route) : undefined;
    if (target) edges.add(`${ui} --> ${target}`);
    else if (l.state === 'missing' || l.state === 'wrong-method') {
      const lost = id('X', nameOf(l.method, l.path));
      nodes.api.set(lost, label(`${nameOf(l.method, l.path)}: ${l.state === 'missing' ? 'no such route' : 'wrong method'}`));
      edges.add(`${ui} -. "broken call" .-> ${lost}`);
    }
  }
  for (const c of collections) {
    const data = id('D', c.name);
    nodes.data.set(data, label(c.name));
    for (const m of c.modules ?? []) {
      const ui = id('U', m);
      if (!nodes.ui.has(ui) && !nodes.ui.size && routes.length) continue;
      nodes.ui.set(ui, label(m));
      edges.add(`${ui} --> RULES`);
    }
    edges.add(c.rules ? `RULES --> ${data}` : `RULES -. "no matching rule" .-> ${data}`);
  }

  const group = (name: string, title: string, items: Map<string, string>, shape: [string, string]) => (items.size ? [`  subgraph ${name}["${title}"]`, ...[...items].map(([n, text]) => `    ${n}${shape[0]}${text}${shape[1]}`), '  end'] : []);
  const lines = [
    'flowchart LR',
    ...group('FRONTEND', 'Frontend modules', nodes.ui, ['[', ']']), ...group('API', 'API endpoints', nodes.api, ['[', ']']),
    ...(secured.size ? ['  AUTH{{"Sign-in check"}}'] : []), ...(collections.length ? ['  RULES{{"Firestore rules"}}'] : []),
    ...group('DATA', 'Database and Firestore collections', nodes.data, ['[(', ')]']),
    ...[...edges].map((e) => `  ${e}`),
  ];
  // Red outlines repeat what the dotted arrows and labels say.
  const bad = [...unsecured, ...[...ids].filter(([k]) => k.startsWith('X|')).map(([, v]) => v)];
  if (bad.length) lines.push('  classDef attention stroke:#d03b3b,stroke-width:2px', `  class ${bad.join(',')} attention`);
  return { source: `${lines.join('\n')}\n`, routes: routes.length, grouped, open };
}
