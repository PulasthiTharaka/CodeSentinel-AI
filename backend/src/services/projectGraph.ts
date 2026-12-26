import path from 'node:path';
import type { ApiLink, FormInfo, ProjectReport } from '../types.js';
import { resolveImport } from '../utils/imports.js';
import { lineFinder, maskComments } from '../utils/sourceText.js';
import { extractApiCalls, segmentsOf, type ApiCall } from './apiCalls.js';
import type { SourceFile } from './fileFilter.js';
import { firestoreMismatches } from './firestoreGraph.js';
import { dataOf, findMounts, PUBLIC_ROUTE, routeCode, type Route } from './routeExtractor.js';
import { finding, type Meta } from './rule.js';
import type { RawFinding } from './secretScanner.js';
import { OWNERSHIP, VALIDATES, WRITE } from './staticRules.js';

/** Joins the parts of a project together, and finds the mistakes that no single file shows. */
export interface ProjectGraph {
  links: ProjectReport['links'];
  findings: RawFinding[];
  /** Connections of some files, as text for an AI prompt. Names only, never code. */
  describe: (paths: ReadonlySet<string>) => string;
  /** Files that carry requests, sign-in or data access. */
  connected: ReadonlySet<string>;
}

const MAX_LINKS = 300;
const MAX_PER_KIND = 60;
const cross = (meta: Meta, file: string, line: number): RawFinding => ({ ...finding(meta, file, line), source: 'cross-file' });
const nameOf = (r: Route) => `${r.method} ${r.path}`;

const isParam = (s: string) => /^[:*{[]/.test(s);
/** Does a route pattern accept these segments? 2: every fixed part is equal, 1: a run-time value meets a fixed part. */
function fits(route: string[], call: string[]): 0 | 1 | 2 {
  let best: 1 | 2 = 2;
  for (const [i, r] of route.entries()) {
    if (r.startsWith('*')) return best;
    const c = call[i];
    if (c === undefined) return 0;
    if (isParam(r)) continue;
    if (c === ':p') best = 1;
    else if (c.toLowerCase() !== r.toLowerCase()) return 0;
  }
  return route.length === call.length ? best : 0;
}

interface Match { state: ApiLink['state']; route: Route | null; methods: string[] }

function matcher(routes: Route[], opaque: string[]) {
  const api = routes.filter((r) => r.method !== 'PAGE').map((route) => ({ route, segments: segmentsOf(route.path) }));
  const firsts = new Set(api.map((r) => r.segments[0]?.toLowerCase()));
  const outside = opaque.map(segmentsOf).filter((s) => s.length);
  const known = new Map<string, Match>();
  return (call: ApiCall): Match => {
    const key = `${call.method} ${call.prefix.join('/')} ${call.segments.join('/')}`;
    const seen = known.get(key);
    if (seen) return seen;
    const found = find(call);
    known.set(key, found);
    return found;
  };
  function find(call: ApiCall): Match {
    const full = [...call.prefix, ...call.segments];
    // A proxy often strips or adds the first part, such as /api.
    const variants = [full, call.segments, ...(/^api$/i.test(full[0] ?? '') && full.length > 1 ? [full.slice(1)] : [])];
    for (const v of variants) {
      const hits = api.map((r) => ({ ...r, fit: fits(r.segments, v) })).filter((r) => r.fit).sort((a, b) => b.fit - a.fit);
      if (hits.length) return pick(call, hits);
    }
    // The base address is unknown, so a route that ends the same way also counts.
    if (call.segments.some((s) => s !== ':p')) {
      const tail = api.filter((r) => r.segments.length > call.segments.length && r.segments.length <= call.segments.length + 3 && fits(r.segments.slice(-call.segments.length), call.segments) === 2);
      if (tail.length) return pick(call, tail);
    }
    if (outside.some((o) => o.every((s, i) => full[i] === s))) return { state: 'unknown', route: null, methods: [] };
    // Only judge addresses that look like this backend's.
    const ours = variants.some((v) => firsts.has(v[0]?.toLowerCase()) || v[0]?.toLowerCase() === 'api');
    return { state: ours && api.length ? 'missing' : 'unknown', route: null, methods: [] };
  }
  function pick(call: ApiCall, all: { route: Route; segments: string[] }[]): Match {
    let hits = all;
    const same = hits.find((h) => call.method === '*' || h.route.method === call.method);
    if (same) return { state: 'matched', route: same.route, methods: [] };
    // POST /orders/confirm is a route of its own, not GET /orders/:id with the ID "confirm".
    hits = all.filter((h) => {
      const sent = call.segments.slice(-h.segments.length);
      return !h.segments.slice(-sent.length).some((r, i) => isParam(r) && /^[a-z][\w-]*$/i.test(sent[i]!) && sent[i] !== ':p');
    });
    if (!hits.length) return { state: 'missing', route: null, methods: [] };
    return { state: 'wrong-method', route: hits[0]!.route, methods: [...new Set(hits.map((h) => h.route.method))] };
  }
}

function distance(a: string, b: string): number {
  let row = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const next = [i];
    for (let j = 1; j <= b.length; j++) next[j] = Math.min(row[j]! + 1, next[j - 1]! + 1, row[j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1));
    row = next;
  }
  return row[b.length]!;
}

// ---------- Values the server should not take from the browser ----------

const TRUSTED: { fields: RegExp; safe: RegExp; meta: (field: string) => Pick<Meta, 'severity' | 'cwe' | 'explanation' | 'recommendation' | 'example'> }[] = [
  { fields: /^(?:price|total|amount|sub_?total|discount|cost|unit_?price|(?:grand|order|cart)_?total|total_?(?:price|amount)|balance|credits)$/i,
    safe: /\.reduce\(|\bcalc\w*\(|\bcompute\w*\(|priceOf|getPrice|\.(?:unit_?)?price\s*\*|\*\s*\w+(?:\??\.\w+)*\.(?:unit_?)?price\b/i,
    meta: (f) => ({ severity: 'High', cwe: 'CWE-602', explanation: `The page sends ${f}, and the server uses it without working it out again from its own prices. Anyone can edit the request and pay what they like.`, recommendation: `Remove ${f} from the request. Send product IDs and quantities, and calculate the amount from the database.`, example: 'const products = await db.product.findMany({ where: { id: { in: items.map((i) => i.id) } } });\nconst total = items.reduce((sum, i) => sum + priceOf(products, i.id) * i.quantity, 0);' }) },
  { fields: /^(?:roles?|is_?admin|permissions?|is_?staff|user_?role)$/i, safe: /requireAdmin|requireRole|checkRole|\b(?:req|request)\.user\??\.(?:role|isAdmin)/,
    meta: (f) => ({ severity: 'High', cwe: 'CWE-269', explanation: `The page sends ${f}, and the server stores or uses it. A normal user can send another value and give themselves more rights.`, recommendation: `Set ${f} on the server, and let only administrators change it through a separate route.`, example: "const user = await db.user.create({ data: { email, passwordHash, role: 'user' } });" }) },
  { fields: /^(?:user_?id|owner_?id|customer_?id|account_?id|uid)$/i, safe: /\b(?:req|request)\.(?:user|auth|session)\b|locals\.(?:user|uid)|currentUser/,
    meta: (f) => ({ severity: 'High', cwe: 'CWE-639', explanation: `The page sends ${f}, and the server believes it. By sending another person's ID, a visitor can act in their name.`, recommendation: 'Take the user from the verified session or token, never from the request body.', example: 'const userId = req.user.id; // set by the sign-in middleware' }) },
  { fields: /^(?:status|state|paid|is_?paid|payment_?status|approved|is_?approved|verified|is_?verified)$/i, safe: /\.includes\(|\benum\b|\bswitch\s*\(/,
    meta: (f) => ({ severity: 'Medium', cwe: 'CWE-841', explanation: `The page sends ${f}, and the server saves it without checking which changes are allowed. A user can skip steps, such as marking their own order as paid.`, recommendation: 'Allow only listed values and transitions, and check who may make each one.', example: "const NEXT = { draft: ['submitted'], submitted: ['approved', 'rejected'] };\nif (!NEXT[order.status]?.includes(req.body.status)) return res.status(409).end();" }) },
];

function trustedFields(route: Route, call: ApiCall): RawFinding[] {
  const code = routeCode(route);
  const reads = new Set(route.bodyFields ?? []);
  const out: RawFinding[] = [];
  for (const rule of TRUSTED) {
    const field = call.fields.find((f) => rule.fields.test(f) && reads.has(f));
    if (!field || rule.safe.test(code) || rule.safe.test(route.handler.slice(0, 300))) continue;
    // A schema that lists allowed values is enough for a status.
    if (rule.meta(field).cwe === 'CWE-841' && VALIDATES.test(code)) continue;
    if (/^(?:roles?|is_?admin|permissions?)/i.test(field) && /\/admin(?:\/|$)/i.test(route.path) && route.authHint) continue;
    const at = code.search(new RegExp(`\\b${field}\\b`));
    const base = route.impl ?? { file: route.file, line: route.line };
    out.push(cross({
      title: `Server trusts "${field}" sent by the browser on ${nameOf(route)}`, category: 'Logic/Edge Cases', confidence: 84, ...rule.meta(field),
      explanation: `${rule.meta(field).explanation} It is sent from ${call.file}:${call.line}.`,
    }, base.file, base.line + (at < 0 ? 0 : lineFinder(code)(at) - 1)));
  }
  return out;
}

// ---------- Graph ----------

function contracts(calls: ApiCall[], routes: Route[], opaque: string[]) {
  const match = matcher(routes, opaque);
  const names = routes.filter((r) => r.method !== 'PAGE').map((r) => ({ r, text: r.path }));
  const links: (ApiLink & { call: ApiCall; to: Route | null })[] = [];
  const broken = new Map<string, { call: ApiCall; m: Match; places: number }>();
  const findings: RawFinding[] = [];
  const reported = new Set<string>();
  for (const call of calls) {
    const m = match(call);
    const shown = `/${[...(m.state === 'missing' || m.state === 'unknown' ? call.prefix : []), ...call.segments].join('/')}`.replace(/:p\b/g, ':id');
    links.push({ method: call.method === '*' ? 'ANY' : call.method, path: shown, file: call.file, line: call.line, state: m.state, route: m.route && nameOf(m.route), routeFile: m.route?.file ?? null, signIn: m.route?.authHint ?? false, data: m.route ? dataOf(routeCode(m.route)) : [], call, to: m.route });
    if (m.state === 'missing' || m.state === 'wrong-method') {
      const key = `${call.method} ${shown}`;
      const seen = broken.get(key);
      if (seen) seen.places++;
      else broken.set(key, { call, m, places: 1 });
    }
    if (m.state !== 'matched' || !m.route) continue;
    for (const f of trustedFields(m.route, call)) {
      if (reported.has(f.title)) continue;
      reported.add(f.title);
      findings.push(f);
    }
    // Different names for the same thing, such as qty and quantity.
    const wanted = m.route.bodyFields ?? [];
    const code = routeCode(m.route);
    if (call.exact && call.fields.length && wanted.length && WRITE.has(m.route.method) && !/\.\.\.\s*(?:req|request)\.body|[(,:=]\s*(?:req|request)\.body\s*[,);]/.test(code.replace(/\}\s*=\s*(?:req|request)\.body/g, ''))) {
      const absent = wanted.filter((f) => !call.fields.includes(f));
      const extra = call.fields.filter((f) => !wanted.includes(f));
      const key = `fields ${nameOf(m.route)}`;
      if (absent.length && extra.length && !reported.has(key)) {
        reported.add(key);
        findings.push(cross({
          title: `Frontend and backend use different field names on ${nameOf(m.route)}`, severity: 'Medium', category: 'Logic/Edge Cases', cwe: null, confidence: 74,
          explanation: `The page sends ${extra.slice(0, 5).join(', ')}, which the server never reads. The server reads ${absent.slice(0, 5).join(', ')}, which the page never sends. Those values arrive empty. The route is in ${m.route.file}:${m.route.line}.`,
          recommendation: 'Use the same names on both sides. A type or schema shared by both parts keeps them equal.',
        }, call.file, call.line));
      }
    }
  }
  for (const [key, { call, m, places }] of [...broken].slice(0, MAX_PER_KIND)) {
    const [method, shown] = key.replace(/^\*/, 'ANY').split(' ') as [string, string];
    const more = places > 1 ? ` The same request is sent from ${places} places.` : '';
    if (m.state === 'wrong-method') {
      findings.push(cross({
        title: `Frontend sends ${method} ${shown}, but the backend expects ${m.methods.join(' or ')}`, severity: 'High', category: 'Logic/Edge Cases', cwe: null, confidence: 86,
        explanation: `The address exists in ${m.route!.file}:${m.route!.line}, but not for this method. The request always fails with 404 or 405, so this feature does not work.${more}`,
        recommendation: `Send ${m.methods.join(' or ')} from the page, or add a ${method} route to the backend.`,
      }, call.file, call.line));
      continue;
    }
    const near = names.map((n) => ({ ...n, d: distance(n.text.toLowerCase(), shown.toLowerCase()) - (n.r.method === method ? 1 : 0) })).sort((a, b) => a.d - b.d)[0];
    const hint = near && near.d <= Math.max(3, shown.length * 0.3) ? ` The closest route is ${nameOf(near.r)}.` : '';
    findings.push(cross({
      title: `Frontend calls an endpoint that does not exist: ${method} ${shown}`, severity: 'High', category: 'AI-Generated Smells', cwe: null, confidence: 82,
      explanation: `No route in the scanned backend answers this address, so the request fails with 404.${hint}${more} This often happens when an AI assistant writes the page and the server at different times.`,
      recommendation: 'Correct the address, or write the missing route. If another service answers it, mark this as Ignored.',
    }, call.file, call.line));
  }
  return { links, findings };
}

/** A route without the protection that the routes beside it have. */
function siblings(routes: Route[]): RawFinding[] {
  const byFile = new Map<string, Route[]>();
  for (const r of routes) if (r.method !== 'PAGE') byFile.set(r.file, [...(byFile.get(r.file) ?? []), r]);
  const findings: RawFinding[] = [];
  for (const [file, group] of byFile) {
    const priv = group.filter((r) => !PUBLIC_ROUTE.test(r.path));
    for (const r of priv) {
      const others = priv.filter((o) => o !== r);
      const write = WRITE.has(r.method);
      if (!r.authHint) {
        // Public lists next to protected changes are normal, so reads are compared with reads.
        const peers = write ? others.filter((o) => o.authHint) : others.filter((o) => o.authHint && o.method === 'GET');
        if (!peers.length || peers.length * 2 < others.filter((o) => (write ? WRITE.has(o.method) : o.method === 'GET')).length) continue;
        findings.push(cross({
          title: `Sign-in check missing on ${nameOf(r)}, unlike the routes beside it`, severity: write ? 'High' : 'Medium', category: 'Security', cwe: 'CWE-862', confidence: write ? 88 : 66,
          explanation: `${peers.length === 1 ? 'Another route' : `${peers.length} other routes`} in ${path.posix.basename(file)} check who is calling, for example ${nameOf(peers[0]!)}. This one does not, so it was probably forgotten.`,
          recommendation: 'Add the same middleware here, or apply it once to the whole router. If the route is meant to be public, mark this as Ignored.',
          example: "router.use(requireAuth);            // protects every route below\nrouter.delete('/:id', removeOrder);",
        }, file, r.line));
      } else if (r.path.includes(':') && (r.inline || r.impl) && !/\/admin(?:\/|$)/i.test(r.path) && !OWNERSHIP.test(routeCode(r))) {
        const owners = others.filter((o) => o.path.includes(':') && OWNERSHIP.test(routeCode(o)));
        if (!owners.length) continue;
        findings.push(cross({
          title: `Owner check missing on ${nameOf(r)}, unlike the routes beside it`, severity: 'High', category: 'Security', cwe: 'CWE-639', confidence: 82,
          explanation: `${nameOf(owners[0]!)} compares the record with the signed-in user, but this route does not. Any signed-in user can change the ID and reach another person's data.`,
          recommendation: 'Include the signed-in user in the query, and return 404 when nothing matches.',
          example: 'const order = await db.order.findFirst({ where: { id: req.params.id, userId: req.user.id } });\nif (!order) return res.status(404).end();',
        }, file, r.line));
      }
    }
  }
  return findings.slice(0, MAX_PER_KIND * 2);
}

const EXTERNAL_CALLER = /webhook|callback|cron|health|status|metrics|public|oauth|\/v\d+\//i;

function uncalled(routes: Route[], links: { to: Route | null; state: string }[]): { count: number; findings: RawFinding[] } {
  const called = new Set(links.map((l) => l.to));
  // A call with the wrong method was meant for this address, and is already reported.
  const intended = new Set(links.filter((l) => l.state === 'wrong-method').map((l) => l.to!.path));
  const api = routes.filter((r) => r.method !== 'PAGE');
  // Without enough known callers, silence says more about the scan than about the code.
  if (called.size < 3) return { count: 0, findings: [] };
  const unused = new Map<string, Route[]>();
  for (const r of api) if (!called.has(r) && !intended.has(r.path) && !EXTERNAL_CALLER.test(r.path) && !PUBLIC_ROUTE.test(r.path)) unused.set(r.file, [...(unused.get(r.file) ?? []), r]);
  const count = [...unused.values()].reduce((n, l) => n + l.length, 0);
  return { count, findings: [...unused].slice(0, MAX_PER_KIND).map(([file, list]) => cross({
    title: `${list.length === 1 ? 'Route is' : `${list.length} routes are`} never called by the frontend`, severity: 'Info', category: 'AI-Generated Smells', cwe: null, confidence: 55,
    explanation: `No request to ${list.slice(0, 6).map(nameOf).join(', ')}${list.length > 6 ? ` and ${list.length - 6} more` : ''} was found. Unused routes still have to be secured and maintained.`,
    recommendation: 'Delete them, unless a mobile app, another service or a customer uses them.',
  }, file, list[0]!.line)) };
}

function deadComponents(files: SourceFile[]): RawFinding[] {
  const UI = /\.(?:[jt]sx|vue|svelte)$/;
  const code = files.filter((f) => /\.(?:[cm]?[jt]sx?|vue|svelte|astro|mdx?|html?)$/.test(f.path)).map((f) => ({ path: f.path, text: maskComments(f.path, f.content) }));
  // Files found by pattern or by folder have no visible import.
  if (code.some((f) => /import\.meta\.glob|require\.context|unplugin-vue-components/.test(f.text))) return [];
  const paths = new Set(files.map((f) => f.path));
  const imported = new Set<string>();
  const named = new Map<string, number>();
  for (const f of code) {
    for (const m of f.text.matchAll(/(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\(\s*)["']([^"'\n]+)["']/g)) { const hit = resolveImport(f.path, m[1]!, paths); if (hit && hit !== f.path) imported.add(hit); }
    for (const w of new Set(f.text.match(/\b[A-Z][A-Za-z0-9]{2,}\b/g))) named.set(w, (named.get(w) ?? 0) + 1);
  }
  const dead: RawFinding[] = [];
  for (const f of code) {
    const name = path.posix.basename(f.path).replace(/\.\w+$/, '');
    if (!UI.test(f.path) || !/^[A-Z][A-Za-z0-9]+$/.test(name) || /^(?:App|Main|Root|Index)$/.test(name) || /(?:^|\/)(?:app|pages)\/.*(?:page|layout|_app)|\.(?:test|spec|stories)\.|(?:^|\/)(?:tests?|__tests__)\//i.test(f.path)) continue;
    if (imported.has(f.path) || (named.get(name) ?? 0) > 1) continue;
    dead.push(cross({
      title: `Component is never used: ${name}`, severity: 'Info', category: 'AI-Generated Smells', cwe: null, confidence: 72,
      explanation: 'No other file imports or names this component. It may be left over from an earlier version, or a screen that was never connected.',
      recommendation: 'Delete the file, or connect it to a page.',
    }, f.path, 1));
  }
  return dead.slice(0, MAX_PER_KIND);
}

export function buildGraph(files: SourceFile[], routes: Route[], forms: FormInfo[]): ProjectGraph {
  const calls = extractApiCalls(files, new Map(forms.map((f) => [f.file, f.fields])));
  const masked = files.filter((f) => /\.[cm]?[jt]s$/.test(f.path) && f.content.includes('.use(')).map((f) => ({ path: f.path, content: maskComments(f.path, f.content) }));
  const { links, findings } = contracts(calls, routes, findMounts([...masked, ...files.filter((f) => !masked.some((m) => m.path === f.path))]).opaque);
  const unused = uncalled(routes, links);
  const firestore = firestoreMismatches(files);
  const order = { missing: 0, 'wrong-method': 1, matched: 2, unknown: 3 };
  const judged = links.filter((l) => l.state !== 'unknown');
  const connected = new Set(links.flatMap((l) => [l.file, ...(l.to ? [l.to.file, ...(l.to.impl ? [l.to.impl.file] : [])] : [])]));

  return {
    links: {
      apiCalls: judged.length, matched: judged.filter((l) => l.state === 'matched').length, uncalledRoutes: unused.count, collections: firestore.collections,
      items: [...judged].sort((a, b) => order[a.state] - order[b.state]).slice(0, MAX_LINKS).map(({ call: _c, to: _t, ...l }) => l),
    },
    findings: [...findings, ...siblings(routes), ...firestore.findings, ...unused.findings, ...deadComponents(files)],
    connected,
    describe(paths) {
      const lines = new Set<string>();
      for (const l of judged) if (paths.has(l.file) || (l.to && (paths.has(l.to.file) || (l.to.impl && paths.has(l.to.impl.file))))) {
        lines.add(`${l.file}:${l.line} sends ${l.method} ${l.path}${l.call.fields.length ? ` {${l.call.fields.slice(0, 10).join(', ')}}` : ''} -> ${l.route ? `${l.route} in ${l.routeFile} (${l.signIn ? 'sign-in checked' : 'no sign-in check seen'}${l.data.length ? `; data: ${l.data.join(', ')}` : ''})` : 'no route found'}`);
      }
      for (const r of routes) if (r.impl && (paths.has(r.file) || paths.has(r.impl.file))) lines.add(`${nameOf(r)} in ${r.file} runs ${r.impl.file}:${r.impl.line} (${r.authHint ? 'sign-in checked' : 'no sign-in check seen'})`);
      return [...lines].slice(0, 80).join('\n');
    },
  };
}
