import type { Endpoint, FormInfo } from '../types.js';
import { importOf, resolveImport } from '../utils/imports.js';
import { bodyAfter, closing, commas, lineFinder, maskComments, maskStrings } from '../utils/sourceText.js';
import type { SourceFile } from './fileFilter.js';

/** "auth" but not "author"; "authorize" still counts. */
const AUTH = /auth(?!or(?!i[sz]))|session|requireUser|requireLogin|ensureLoggedIn|protect|guard|verifyToken|isAdmin|requireAdmin|requireRole|checkRole|jwt|login_required|current_user/i;
/** Signs of an access check inside a handler body. */
export const AUTH_IN_BODY = /\breq(?:uest)?\.(?:user|auth|session)\b|getServerSession|getSession\(|getToken\(|currentUser|verifyIdToken|jwt\.verify|jwtVerify|isAuthenticated|auth\(\)|auth\.getUser|locals\.(?:user|uid)|\$request->user\(\)|Auth::/;
/** Routes that must be reachable while signed out. */
export const PUBLIC_ROUTE = /(?:^|[/-])(?:log-?in|sign-?in|sign-?up|register|log-?out|sign-?out|forgot|reset|refresh|callback|oauth|google|github|webhooks?|health\w*|ping|csrf|contact|newsletter|subscribe)(?:[/-]|$)|^(?:\/api)?\/status$/i;
export const LOGIN_ROUTE = /(?:log-?in|sign-?in|authenticate|token)(?:\/|$)/i;

const JS = /\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/;
const MAX_HANDLER = 3000;
export const MAX_ROUTES = 2000;

export interface Route extends Endpoint {
  /** Source from the route definition to the next one. In memory only. */
  handler: string;
  /** False when the handler is a reference to a function defined elsewhere. */
  inline: boolean;
  /** The function a route refers to, when it was found in this or another file. */
  impl?: { file: string; line: number; code: string };
}
/** What the route really runs, wherever it is written. */
export const routeCode = (r: Route): string => r.impl?.code ?? r.handler;

function join(prefix: string, route: string): string {
  const full = `/${prefix}/${route}`.replace(/\/{2,}/g, '/');
  return full.length > 1 ? full.replace(/\/$/, '') : full;
}

interface Mount { prefix: string; auth: boolean }
/** Middleware applied with app.use(x), leaving out mounted routers such as authRoutes. */
const middlewareAuth = (args: string): boolean => AUTH.test(args.replace(/\b\w*(?:routes?|router|controller)\b/gi, ''));
const USE = /\b([\w$]+)\.use\(\s*(?:["'`]([^"'`\n]+)["'`]\s*,)?([^;\n]{1,300})\)/g;

export interface Mounts {
  /** Router files, with the full address they are reached at. */
  files: Map<string, Mount>;
  /** Routers declared and mounted in one file: file, then variable name. */
  local: Map<string, Map<string, Mount>>;
  /** Addresses handled by something this scan cannot read, such as a proxy or a static folder. */
  opaque: string[];
}

/** Map routers to where they are mounted, e.g. app.use('/api/users', requireAuth, userRoutes), through any number of files. */
export function findMounts(files: SourceFile[]): Mounts {
  const paths = new Set(files.map((f) => f.path));
  const edges = new Map<string, { from: string; owner: string; prefix: string; auth: boolean }>();
  const local = new Map<string, Map<string, Mount & { owner: string }>>();
  const opaque = new Set<string>();
  for (const file of files) {
    if (!JS.test(file.path)) continue;
    const { content } = file;
    const uses = [...content.matchAll(USE)];
    if (!uses.length) continue;
    const global = uses.some((m) => m[1] === 'app' && m[2] === undefined && middlewareAuth(m[3]!));
    for (const m of uses) {
      const args = m[3]!;
      const auth = global || middlewareAuth(args);
      const prefix = m[2] ?? '';
      let known = false;
      for (const ident of new Set(args.match(/(?<![.\w$])[A-Za-z_$][\w$]*/g))) {
        const spec = importOf(content, ident)?.spec ?? (ident === 'require' ? args.match(/require\(\s*["'](\.[^"']+)["']/)?.[1] : undefined);
        const target = spec ? resolveImport(file.path, spec, paths) : null;
        // Middleware is imported too, so only files that define routes or mount others count.
        if (target && target !== file.path && !edges.has(target)) edges.set(target, { from: file.path, owner: m[1]!, prefix, auth });
        if (target) known = true;
        if (!spec && new RegExp(`(?:const|let|var)\\s+${ident.replace(/\$/g, '\\$&')}\\s*=[^;\\n]*\\bRouter\\(`).test(content)) {
          const names = local.get(file.path) ?? new Map<string, Mount & { owner: string }>();
          local.set(file.path, names.set(ident, { prefix, auth, owner: m[1]! }));
          known = true;
        }
      }
      if (!known && prefix.startsWith('/')) opaque.add(prefix);
    }
  }
  const found = new Map<string, Mount>();
  const resolve = (target: string, seen: string[]): Mount => {
    const done = found.get(target);
    const edge = edges.get(target);
    if (done) return done;
    if (!edge || seen.includes(target)) return { prefix: '', auth: false };
    const parent = resolve(edge.from, [...seen, target]);
    const owner = local.get(edge.from)?.get(edge.owner);
    const mount = { prefix: join(join(parent.prefix, owner?.prefix ?? ''), edge.prefix), auth: parent.auth || owner?.auth === true || edge.auth };
    found.set(target, mount);
    return mount;
  };
  for (const target of edges.keys()) resolve(target, []);
  return { files: found, local, opaque: [...opaque] };
}

/** Find a function by name in a file: a declaration, an assignment, a property or a method. */
function findFunction(file: SourceFile, bare: string, name: string): Route['impl'] | null {
  const id = name.replace(/\$/g, '\\$&');
  const at = [`\\bfunction\\s+${id}\\b`, `\\b(?:const|let|var)\\s+${id}\\b[^=\\n]{0,200}=`, `\\bexports\\.${id}\\s*=`, `(?<![\\w$.])${id}\\s*[:=]\\s*(?=(?:async\\b|function\\b|\\(|\\w+\\())`, `^[ \\t]*(?:(?:public|private|static|async)\\s+)*${id}\\s*(?=\\()`]
    .map((re) => new RegExp(re, 'm').exec(bare)).find(Boolean);
  if (!at) return null;
  let from = at.index + at[0].length;
  // asyncHandler(async (req, res) => ...) and similar wrappers.
  const wrap = /^\s*(?!async\b|function\b)[\w$.]+\(\s*(?=async\b|function\b|\()/.exec(bare.slice(from, from + 120));
  if (wrap) from += wrap[0].length;
  from += /^\s*(?:async\s+)?(?:function\b\s*[\w$]*)?/.exec(bare.slice(from, from + 80))![0].length;
  const range = bodyAfter(bare, from);
  return range ? { file: file.path, line: lineFinder(file.content)(at.index + (at[0].match(/^\s*/)?.[0].length ?? 0)), code: file.content.slice(at.index, range[1] + 1) } : null;
}

/** Follow routes such as router.get('/:id', orders.getOne) to the function that answers them. */
function followHandlers(routes: Route[], files: SourceFile[]): void {
  const byPath = new Map(files.map((f) => [f.path, f]));
  const paths = new Set(byPath.keys());
  const masked = new Map<string, string>();
  const bareOf = (f: SourceFile) => masked.get(f.path) ?? masked.set(f.path, maskStrings(f.content)).get(f.path)!;
  for (const r of routes) {
    if (r.inline || r.method === 'PAGE') continue;
    const file = byPath.get(r.file)!;
    if (/\.php$/.test(r.file)) {
      const m = /\[\s*(\w+)::class\s*,\s*["'](\w+)["']|["'](\w+)@(\w+)["']/.exec(r.handler);
      const target = m && files.find((f) => f.path.endsWith(`/${m[1] ?? m[3]}.php`));
      if (m && target) r.impl = findFunction(target, bareOf(target), (m[2] ?? m[4])!) ?? undefined;
    } else if (JS.test(r.file)) {
      const bare = maskStrings(r.handler);
      const open = bare.indexOf('(');
      const end = closing(bare, open, 3000);
      if (open < 0 || end < 0) continue;
      const last = bare.slice((commas(bare, open, end).filter((c) => bare.slice(c + 1, end).trim()).pop() ?? open) + 1, end);
      const m = /^\s*(?:[\w$]+\(\s*)?([\w$]+)(?:\.([\w$]+))?(?:\.bind\([^)]*\))?\s*\)?\s*,?\s*$/.exec(last);
      if (!m) continue;
      const from = importOf(file.content, m[1]!);
      const path = from && resolveImport(r.file, from.spec, paths);
      const target = from ? path && byPath.get(path) : file;
      if (target) r.impl = findFunction(target, bareOf(target), m[2] ?? from?.exported ?? m[1]!) ?? undefined;
    }
    if (!r.impl) { delete r.impl; continue; }
    const fields = r.method === 'GET' ? [] : bodyFields(r.impl.code);
    if (fields.length) r.bodyFields = [...new Set([...(r.bodyFields ?? []), ...fields])].slice(0, 20);
    r.authHint ||= !PUBLIC_ROUTE.test(r.path) && AUTH_IN_BODY.test(r.impl.code);
  }
}

/** Body fields a handler reads: req.body.x, destructuring, and Python or PHP equivalents. */
function bodyFields(handler: string): string[] {
  const names = new Set<string>();
  for (const m of handler.matchAll(/\b(?:req|request|ctx\.request)\.body\??\.(\w+)/g)) names.add(m[1]!);
  for (const m of handler.matchAll(/\{([^{}]{1,400})\}\s*=\s*(?:\(?\s*await\s+)?(?:req|request|ctx\.request)\.(?:body\b|json\(\))/g)) {
    for (const part of m[1]!.split(',')) {
      const name = part.trim().match(/^(\w+)/)?.[1];
      if (name) names.add(name);
    }
  }
  for (const m of handler.matchAll(/\$request->(?:input|get|post)\(\s*["'](\w+)["']|request\.(?:form|json|get_json\(\))(?:\.get\(|\[)\s*["'](\w+)["']|formData\.get\(\s*["'](\w+)["']/g)) names.add((m[1] ?? m[2] ?? m[3])!);
  return [...names].filter((n) => !/^(?:map|filter|length|forEach|toString)$/.test(n)).slice(0, 20);
}

/** Fields of the first successful JSON answer: res.json({ id, total: x }). */
function responseFields(code: string): string[] {
  const bare = maskStrings(code);
  for (const m of bare.matchAll(/\b(?:res|reply|response|c|ctx|NextResponse|Response)(?:\.(?:status|code)\(\s*(\d{3})\s*\))?\.(?:json|send)\(\s*\{/g)) {
    if (m[1] && !m[1].startsWith('2')) continue;
    const open = m.index + m[0].length - 1;
    const end = closing(bare, open, 2000);
    if (end < 0) continue;
    const names = [open, ...commas(bare, open, end)].map((at) => /^[\s,{]*([A-Za-z_$][\w$]*)\s*(?=[:,}]|$)/.exec(bare.slice(at, end + 1))?.[1]).filter((n) => n !== undefined);
    // An answer that only carries an error belongs to a failure branch.
    if (names.length && !names.every((n) => /^(?:error|errors|message)$/.test(n))) return [...new Set(names)].slice(0, 20);
  }
  return [];
}

/** Tables and collections named in a handler. */
export function dataOf(code: string): string[] {
  const names = new Set<string>();
  for (const m of code.matchAll(/\b(?:prisma|db|tx)\.(\w+)\.(?:find|create|update|delete|upsert|count|aggregate|groupBy)\w*\(|\b(?:collection|from|table|knex)\(\s*(?:\w+\s*,\s*)?["'`](\w+)["'`]|\b(?:FROM|INTO|UPDATE|JOIN)\s+["'`]?([a-z_]\w*)|\b([A-Z]\w+)\.(?:find|findOne|findById|create|updateOne|deleteOne|findAll|findByPk|aggregate)\w*\(/g)) {
    const name = (m[1] ?? m[2] ?? m[3] ?? m[4])!;
    if (!/^(?:set|select|where|Object|Array|JSON|Math|Date|Promise|Schema)$/i.test(name)) names.add(name);
  }
  return [...names].slice(0, 6);
}

export function extractRoutes(input: SourceFile[]): Route[] {
  const files = input.filter((f) => /\.(?:[cm]?[jt]sx?|vue|svelte|astro|py|php|cs)$/.test(f.path) && !/\.(test|spec|d)\./.test(f.path))
    .map((f) => ({ path: f.path, content: maskComments(f.path, f.content) }));
  const mounted = findMounts(files);
  const found = new Map<string, Route>();
  /** Components named in a React Router element. Guards and layouts are included. */
  const componentsOf = (text: string) => [...new Set([...text.matchAll(/<([A-Z]\w*)|\bComponent\s*[:=]\s*\{?\s*([A-Z]\w*)|import\(\s*["'][^"'\n]*?(\w+)(?:\.\w+)?["']/g)].map((m) => (m[1] ?? m[2] ?? m[3])!).filter((n) => n !== 'Route'))].slice(0, 5);

  for (const file of files) {
    const { content } = file;
    const lineOf = lineFinder(content);
    const local: { method: string; route: string; index: number; context: string; auth?: boolean }[] = [];
    const add = (method: string, route: string, index: number, context: string, auth = false) => local.push({ method, route, index, context, auth });

    if (JS.test(file.path)) {
      const mount = mounted.files.get(file.path);
      const here = mounted.local.get(file.path);
      // Frontend code also has api.get('/x'), where api is an HTTP client.
      const serves = /express|fastify|hono|\bkoa\b|elysia|polka|restify|Router\s*\(/i.test(content);
      const prefix = mount?.prefix ?? '';
      const usesAuth = [...content.matchAll(/\b(?:\w*[rR]outer|app|\w*Routes)\.use\(\s*(?!["'`])([^;\n]{1,200})\)/g)].some((m) => middlewareAuth(m[1]!));
      const auth = usesAuth || mount?.auth === true;
      for (const m of content.matchAll(/\b(?:app|router|server|fastify|api|\w*[rR]outer|\w*Routes)\.(get|post|put|patch|delete)\(\s*["'`](\/[^"'`\n]*)["'`]/g)) {
        // Middleware sits between the path and the handler, often on its own line.
        const owner = m[0].slice(0, m[0].indexOf('.'));
        if (/^(?:api|server)$/.test(owner) && !serves) continue;
        const from = m.index + m[0].length;
        const nested = here?.get(owner);
        add(m[1]!.toUpperCase(), join(join(prefix, nested?.prefix ?? ''), m[2]!), m.index, content.slice(from, from + 300).split(/=>|\bfunction\b|\n\s*\n/)[0]!, auth || nested?.auth === true);
      }
      for (const m of content.matchAll(/\.route\(\s*["'`](\/[^"'`\n]*)["'`]\s*\)/g)) {
        const chain = content.slice(m.index + m[0].length, m.index + 1500).split(/;|\n\s*\n/)[0]!;
        for (const c of chain.matchAll(/\.(get|post|put|patch|delete)\(([^)=]{0,200})/g)) add(c[1]!.toUpperCase(), join(prefix, m[1]!), m.index + m[0].length + c.index, c[2]!, auth);
      }
      const next = file.path.match(/(?:^|\/)app\/((?:.*\/)?)(route|page)\.[jt]sx?$/);
      if (next) {
        const route = join('', (next[1] ?? '').replace(/\([^/]+\)\//g, '').replace(/\[+(?:\.\.\.)?(\w+)\]+/g, ':$1'));
        if (next[2] === 'page') add('PAGE', route, 0, content);
        else for (const m of content.matchAll(/export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b/g)) add(m[1]!, route, m.index, content.slice(m.index, m.index + 200));
      }
      const pages = file.path.match(/(?:^|\/)pages\/(.+)\.[jt]sx?$/)?.[1];
      if (pages?.startsWith('api/')) {
        const route = join('', pages.replace(/\/index$/, '').replace(/\[+(?:\.\.\.)?(\w+)\]+/g, ':$1'));
        const methods = new Set([...content.matchAll(/["'](GET|POST|PUT|PATCH|DELETE)["']/g)].map((m) => m[1]!));
        for (const method of methods.size ? methods : ['GET']) add(method, route, 0, content);
      }
      const controller = content.match(/@Controller\(\s*(?:["'`]([^"'`]*)["'`])?\s*\)/);
      if (controller) {
        for (const m of content.matchAll(/@(Get|Post|Put|Patch|Delete)\(\s*(?:["'`]([^"'`]*)["'`])?\s*\)/g)) {
          add(m[1]!.toUpperCase(), join(controller[1] ?? '', m[2] ?? ''), m.index, content.slice(Math.max(0, m.index - 200), m.index + 200));
        }
      }
      // React Router: <Route path="/x"> and { path: '/x', element }.
      if (/react-router|createBrowserRouter|<Route\b/.test(content)) {
        for (const m of content.matchAll(/<Route\b[^>]{0,200}?\bpath=\{?["'`]([^"'`\n]+)["'`]|\bpath\s*:\s*["'`]([^"'`\n]+)["'`]\s*,\s*(?:element|Component|lazy|loader|children)\b/g)) {
          const route = m[1] ?? m[2]!;
          if (route !== '*') add('PAGE', join('', route), m.index, content.slice(m.index, m.index + 200).split('\n')[0]!);
        }
      }
    } else if (file.path.endsWith('.py')) {
      for (const m of content.matchAll(/@\w+\.(get|post|put|patch|delete|route)\(\s*["']([^"'\n]+)["']([^\n]*)/g)) {
        const methods = m[1] === 'route' ? (m[3]!.match(/GET|POST|PUT|PATCH|DELETE/g) ?? ['GET']) : [m[1]!.toUpperCase()];
        for (const method of methods) add(method, join('', m[2]!), m.index, content.slice(m.index, m.index + 300));
      }
    } else if (file.path.endsWith('.cs')) {
      // [Route("api/[controller]")] on the class, [HttpGet("{id}")] on the method.
      for (const c of content.matchAll(/((?:\[[^\]\n]*(?:\[\w+\][^\]\n]*)?\]\s*)*)(?:(?:public|sealed|partial|internal|abstract)\s+)*class\s+(\w+?)Controller\b[^{]*\{/g)) {
        const start = c.index + c[0].length;
        const end = closing(maskStrings(content), start - 1, 200_000);
        const body = content.slice(start, end < 0 ? undefined : end);
        const base = /\bRoute\(\s*"([^"]*)"/.exec(c[1]!)?.[1] ?? '';
        const named = (s: string) => s.replace(/\[controller\]/gi, c[2]!.toLowerCase());
        for (const m of body.matchAll(/\[Http(Get|Post|Put|Patch|Delete)(?:\(\s*(?:"([^"]*)")?[^)\n]*\))?/g)) {
          const own = m[2] ?? '';
          const before = body.slice(0, m.index);
          const attributes = before.slice(Math.max(before.lastIndexOf('}'), before.lastIndexOf(';')) + 1) + body.slice(m.index, m.index + 400).split('{')[0]!;
          const open = /AllowAnonymous/.test(attributes);
          add(m[1]!.toUpperCase(), /^[~/]/.test(own) ? join('', named(own.replace(/^~/, ''))) : join(named(base), named(own)), start + m.index, open ? '' : attributes, !open && /\bAuthorize\b/.test(c[1]!));
        }
      }
      for (const m of content.matchAll(/\b\w+\.Map(Get|Post|Put|Patch|Delete)\(\s*"([^"\n]*)"/g)) add(m[1]!.toUpperCase(), join('', m[2]!), m.index, /\.RequireAuthorization\(/.test(content.slice(m.index, m.index + 1500).split(/\n\s*\w+\.Map/)[0]!) ? 'authorize' : '');
    } else {
      const api = /(?:^|\/)routes\/api\.php$/.test(file.path) ? 'api' : '';
      for (const m of content.matchAll(/Route::(get|post|put|patch|delete)\(\s*["']([^"'\n]*)["'][^;]{0,400}/g)) add(m[1]!.toUpperCase(), join(api, m[2]!), m.index, m[0].slice(m[0].indexOf(',')));
    }

    local.sort((a, b) => a.index - b.index);
    local.forEach((r, i) => {
      const next = local.slice(i + 1).find((n) => n.index > r.index)?.index ?? content.length;
      const handler = content.slice(r.index, Math.min(next, r.index + MAX_HANDLER));
      const p = r.route.replace(/\{(\w+)(?::[^}]*)?\??\}|<(?:\w+:)?(\w+)>/g, (_m, a?: string, b?: string) => `:${a ?? b}`);
      // Routers whose address is unknown can repeat paths such as "/", and are all kept.
      const loose = JS.test(file.path) && /outer\(/.test(content) && !mounted.files.has(file.path) && !mounted.local.has(file.path);
      const key = `${r.method} ${p}${loose ? ` ${file.path}` : ''}`;
      if (found.has(key)) return;
      // A login handler mentions sessions and 401s without requiring either.
      const authHint = !PUBLIC_ROUTE.test(p) && (r.auth === true || AUTH.test(r.context) || (r.method !== 'PAGE' && AUTH_IN_BODY.test(handler)));
      const components = r.method === 'PAGE' && r.index > 0 ? componentsOf(r.context) : [];
      const fields = r.method === 'GET' || r.method === 'PAGE' ? [] : bodyFields(handler);
      found.set(key, {
        method: r.method, path: p, file: file.path, line: lineOf(r.index), authHint, ...(fields.length ? { bodyFields: fields } : {}), ...(components.length ? { components } : {}),
        handler, inline: /=>|\bfunction\b|\bdef\s/.test(handler),
      });
    });
  }
  const routes = [...found.values()].slice(0, MAX_ROUTES);
  followHandlers(routes, files);
  for (const r of routes) {
    if (r.method === 'PAGE') continue;
    const sent = responseFields(routeCode(r));
    const data = dataOf(routeCode(r));
    if (sent.length) r.responseFields = sent;
    if (data.length) r.data = data;
  }
  return routes;
}

export const toEndpoint = ({ handler: _h, inline: _i, impl: _m, ...endpoint }: Route): Endpoint => endpoint;
export const extractEndpoints = (files: SourceFile[]): Endpoint[] => extractRoutes(files).map(toEndpoint);

export function extractForms(files: SourceFile[]): FormInfo[] {
  return files
    .filter((f) => /\.(?:[jt]sx|vue|svelte|astro|html?|ejs|hbs|php|twig)$/.test(f.path) && /<form\b/i.test(f.content))
    .map((f) => ({
      file: f.path,
      fields: [...new Set([...f.content.matchAll(/<(?:input|select|textarea)\b[^>]{0,500}?\bname=["'{]+([\w.-]+)|\bregister\(\s*["'](\w+)["']/gi)].map((m) => (m[1] ?? m[2])!))].slice(0, 30),
    }))
    .slice(0, 300);
}
