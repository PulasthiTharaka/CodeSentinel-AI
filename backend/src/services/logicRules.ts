import { bodyAfter, closing, commas, lineFinder, maskComments, maskStrings } from '../utils/sourceText.js';
import { isAuditable, type SourceFile } from './fileFilter.js';
import { PUBLIC_ROUTE, type Route } from './routeExtractor.js';
import { finding, withoutStrings, type Meta } from './rule.js';
import type { RawFinding } from './secretScanner.js';

/**
 * Checks that follow the structure of the code: loops, effects, handlers and the values
 * that reach them. They cover the mistakes AI coding tools make most often.
 */
const JS = /\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/i;
const JSX = /\.(?:[jt]sx|js)$/i;
/** Keeps the work bounded on generated or hostile files. */
const MAX_MATCHES = 300;
const MAX_REPORTS = 5;

interface Ctx {
  path: string;
  /** Comments blanked. */
  code: string;
  /** Comments and strings blanked, so brackets can be counted. */
  bare: string;
  lineOf: (index: number) => number;
  report: (meta: Meta, index: number) => void;
}

function* matches(text: string, re: RegExp): Generator<RegExpMatchArray & { index: number }> {
  let n = 0;
  for (const m of text.matchAll(re)) {
    if (++n > MAX_MATCHES) return;
    yield m as RegExpMatchArray & { index: number };
  }
}

// ---------- React ----------

function react({ code, bare, report }: Ctx): void {
  const states = new Map<string, string>();
  for (const m of matches(bare, /\[\s*(\w*)\s*,\s*(set\w+)\s*\]\s*=\s*(?:React\.)?useState\b/g)) states.set(m[2]!, m[1]!);

  for (const m of matches(bare, /\buse(?:Layout)?Effect\s*\(/g)) {
    const open = m.index + m[0].length - 1;
    const end = closing(bare, open);
    if (end < 0) continue;
    const split = commas(bare, open, end).at(-1);
    const deps = split === undefined ? '' : bare.slice(split + 1, end).trim();
    const body = bare.slice(open + 1, split ?? end);
    const setters = [...body.matchAll(/\b(set[A-Z]\w*)\s*\(/g)].filter((c) => states.has(c[1]!));
    if (!deps) {
      const loops = setters.length > 0 && !/\bif\s*\(|\?[^.]/.test(body);
      report(loops ? {
        title: 'Effect updates state on every render', severity: 'High', category: 'Logic/Edge Cases', cwe: 'CWE-835', confidence: 82,
        explanation: 'useEffect has no dependency list, so it runs after every render. It also sets state, which causes another render. The page can freeze or call your API without end.',
        recommendation: 'Add a dependency list. Use an empty list to run the effect once.', example: 'useEffect(() => {\n  loadOrders().then(setOrders, setError);\n}, []);',
      } : {
        title: 'Effect runs after every render', severity: 'Low', category: 'Performance', cwe: null, confidence: 60,
        explanation: 'useEffect has no dependency list, so its work is repeated each time the component renders.',
        recommendation: 'Add the values the effect uses as its second argument.', example: 'useEffect(() => { document.title = title; }, [title]);',
      }, m.index);
      continue;
    }
    // Only a direct call in the effect body: calls in callbacks or conditions usually settle.
    const brace = body.search(/=>\s*\{/);
    const start = brace < 0 ? body.indexOf('=>') + 2 : body.indexOf('{', brace) + 1;
    for (const c of setters) {
      const inside = body.slice(start, c.index);
      const depth = [...inside].reduce((n, ch) => n + ('([{'.includes(ch) ? 1 : ')]}'.includes(ch) ? -1 : 0), 0);
      if (c.index < start || depth !== 0 || !/(?:^|[;{}\n])\s*$/.test(inside) || /\b(?:if|else)\b[^;{}]*$/.test(inside)) continue;
      const state = states.get(c[1]!)!;
      const argument = code.slice(open + 1 + c.index + c[0].length, open + 1 + c.index + c[0].length + 60);
      if (!state || !new RegExp(`\\b${state}\\b(?!\\s*[.?])`).test(deps) || /^\s*(?:["'`\d]|true\b|false\b|null\b|undefined\b)/.test(argument)) continue;
      report({
        title: `Effect changes "${state}", which it also depends on`, severity: 'High', category: 'Logic/Edge Cases', cwe: 'CWE-835', confidence: 80,
        explanation: `The effect runs when ${state} changes, and always changes it again. React repeats this until the page stops with "Maximum update depth exceeded".`,
        recommendation: 'Remove the value from the list and use the updater form, or calculate the value while rendering.', example: 'const total = items.reduce((sum, item) => sum + item.price, 0); // no state or effect needed',
      }, open + 1 + c.index);
      break;
    }
  }

  for (const m of matches(bare, /\.map\s*\(/g)) {
    const before = bare.slice(Math.max(0, m.index - 80), m.index);
    if (/Children\s*$/.test(before)) continue;
    const open = m.index + m[0].length - 1;
    const end = closing(bare, open);
    if (end < 0) continue;
    const callback = bare.slice(open + 1, end);
    const params = callback.match(/^\s*(?:function\s*\w*\s*)?\(?\s*(?:\w+|\{[^{}]*\}|\[[^\]]*\])(?:\s*:\s*[^,)=]{1,60})?(?:\s*,\s*(\w+))?/);
    const element = callback.match(/^[^<]{0,300}?=>\s*\(?\s*(?=<[A-Za-z>])|\breturn\s*\(?\s*(?=<[A-Za-z>])/);
    if (!element) continue;
    const from = open + 1 + element.index! + element[0].length;
    const tag = code.slice(from, tagEnd(code, from));
    const key = tag.match(/\bkey\s*=\s*(?:\{((?:[^{}]|\{[^{}]*\}|\$\{[^{}]*\}){0,200})\}|["'])/);
    if (!key) {
      if (/\{\s*\.\.\./.test(tag)) continue;
      report({
        title: 'List items have no key', severity: 'Medium', category: 'Logic/Edge Cases', cwe: null, confidence: 80,
        explanation: 'React cannot tell which item is which, so after adding, removing or sorting, typed text and other state can appear on the wrong row.',
        recommendation: 'Add a key with a stable ID from the data.', example: '{orders.map((order) => <OrderRow key={order.id} order={order} />)}',
      }, from);
    } else if (params?.[1] && key[1] && !/(?:\b[A-Z][A-Z0-9_]+|\])\s*$/.test(before) && !/Array(?:\.from)?\(/.test(before)) {
      const names = withoutStrings(key[1]).match(/[A-Za-z_]\w*/g) ?? [];
      if (names.length && names.every((n) => n === params[1] || n === 'String' || n === 'toString')) {
        report({
          title: 'List position used as key', severity: 'Low', category: 'Logic/Edge Cases', cwe: null, confidence: 68,
          explanation: 'When the list is sorted, filtered or an item is removed, state such as typed text stays with the position and shows up on another item.',
          recommendation: 'Use an ID from the data. The position is fine only for lists that never change.', example: '{orders.map((order) => <OrderRow key={order.id} order={order} />)}',
        }, from);
      }
    }
  }
}

/** End of an opening tag, skipping `>` inside attribute values. */
export function tagEnd(text: string, from: number): number {
  let depth = 0;
  let quote = '';
  const end = Math.min(text.length, from + 4000);
  for (let i = from + 1; i < end; i++) {
    const c = text[i]!;
    if (quote) { if (c === quote) quote = ''; } else if (c === '"' || c === "'" || c === '`') quote = c;
    else if (c === '{') depth++;
    else if (c === '}') depth--;
    else if (c === '>' && depth <= 0) return i + 1;
  }
  return end;
}

// ---------- Promises, loops and database work ----------

/** A call that leaves the process: database, Firestore or HTTP. */
const REMOTE = /\bawait\s+(?:(?:[\w$]+\.){0,4}(?:db|prisma|pool|client|knex|supabase|firestore|collection|\w*[rR]epo(?:sitory)?|\w+Model)\b|(?!(?:Promise|Math|Array|Object|JSON|Bun|Deno)\b)[A-Z][\w$]*\s*\.\s*(?:find|create|update|delete|save|count|insert|aggregate)|(?:getDocs?|setDoc|addDoc|updateDoc|deleteDoc|fetch|axios|query)\b)/;
const WRITE = /\bawait\s+(?!(?:tx|trx|t|batch|transaction|stripe|api|axios|http)\b)[\w$]+(?:\.[\w$]+){0,4}\.(?:create|createMany|insert|insertOne|insertMany|update|updateOne|updateMany|delete|deleteOne|deleteMany|findByIdAndUpdate|findOneAndUpdate|save|upsert|increment|decrement)\s*\(|\bawait\s+(?:setDoc|addDoc|updateDoc|deleteDoc)\s*\(/g;
const SQL_WRITE = /\bawait\s+[\w$.]{1,60}\.?(?:query|execute)\(\s*["'`]\s*(?:INSERT|UPDATE|DELETE)\b/gi;
const TRANSACTION = /transaction|withTransaction|\bBEGIN\b|writeBatch|\.batch\(|\bbatch\.commit/i;

function flow({ path, code, bare, report }: Ctx): void {
  // Requests repeated per item.
  for (const m of matches(bare, /\b(?:for|while)\s*\(|\.(?:map|forEach)\s*\(\s*async\b/g)) {
    const isLoop = !m[0].startsWith('.');
    const open = m.index + m[0].indexOf('(');
    let end = closing(bare, open);
    if (end < 0) continue;
    let body = bare.slice(open, end);
    if (isLoop) {
      // Paging and retrying need one request per turn.
      if (/attempt|retr(?:y|ies)|tries|page|cursor|hasMore|offset|chunk|batch/i.test(body)) continue;
      const next = end + 1 + (bare.slice(end + 1, end + 200).match(/^\s*/)?.[0].length ?? 0);
      if (bare[next] === '{') end = closing(bare, next);
      else end = bare.indexOf(';', next);
      if (end < 0 || end - next > 20_000) continue;
      body = bare.slice(next, end);
    }
    if (REMOTE.test(body)) {
      report({
        title: 'Query inside a loop', severity: 'Medium', category: 'Performance', cwe: 'CWE-1050', confidence: 66,
        explanation: 'One database or network round trip runs per item. A list of 500 items makes 501 calls, so the page gets slower as data grows.',
        recommendation: 'Load everything in one query with IN, a join or a bulk endpoint.', example: 'const users = await db.user.findMany({ where: { id: { in: ids } } });',
      }, m.index);
    }
  }

  // Firestore queries that name conditions but no limit.
  for (const m of matches(bare, /\b(?:getDocs|onSnapshot)\s*\(\s*query\s*\(/g)) {
    const end = closing(bare, m.index + m[0].length - 1);
    if (end < 0 || /\blimit(?:ToLast)?\s*\(/.test(bare.slice(m.index, end))) continue;
    report({
      title: 'Firestore query without a limit', severity: 'Low', category: 'Performance', cwe: 'CWE-770', confidence: 60,
      explanation: 'Every matching document is downloaded and billed as a read, however many there are.', recommendation: 'Add limit() and load more with startAfter().',
      example: "const page = query(collection(db, 'orders'), where('userId', '==', uid), orderBy('createdAt', 'desc'), limit(50));",
    }, m.index);
  }

  const reported = new Set<number>();
  for (const m of matches(bare, /\basync\b/g)) {
    const range = bodyAfter(bare, m.index + 5);
    if (!range) continue;
    const [start, end] = range;
    const body = bare.slice(start, end);
    const source = code.slice(start, end);

    const writes = [...[...body.matchAll(WRITE)].map((w) => w.index), ...[...source.matchAll(SQL_WRITE)].map((w) => w.index)].sort((a, b) => a - b);
    const pair = writes.findIndex((w, i) => i > 0 && !/\b(?:return|else|case|throw)\b/.test(body.slice(writes[i - 1]!, w)));
    if (pair > 0 && !TRANSACTION.test(source) && !reported.has(start + writes[pair - 1]!)) {
      reported.add(start + writes[pair - 1]!);
      report({
        title: 'Related writes are not in one transaction', severity: 'Medium', category: 'Logic/Edge Cases', cwe: 'CWE-662', confidence: 64,
        explanation: 'Several records change one after another. If a later step fails, the earlier ones stay, for example a balance that was reduced for an order that does not exist.',
        recommendation: 'Run the writes in one transaction, or in one Firestore batch.', example: 'await db.$transaction([\n  db.account.update({ where: { id }, data: { balance: { decrement: total } } }),\n  db.order.create({ data: order }),\n]);',
      }, start + writes[pair - 1]!);
    }
    // A function that returns its result leaves the error to its caller.
    if (/\.(?:[jt]sx|vue|svelte)$/i.test(path) && /\bawait\s+(?:fetch|axios|api|supabase)\b/.test(body) && !/\btry\b|\.catch\s*\(|\breturn\s+[^;\s}]/.test(body)) {
      report({
        title: 'Failed request is not handled', severity: 'Low', category: 'Logic/Edge Cases', cwe: 'CWE-755', confidence: 58,
        explanation: 'When the network or server fails, this function stops halfway. The user sees nothing, or a loading state that never ends.',
        recommendation: 'Catch the error, tell the user, and reset the loading state.', example: 'try {\n  setOrders(await loadOrders());\n} catch {\n  setError(\'Orders could not be loaded. Try again.\');\n} finally {\n  setLoading(false);\n}',
      }, m.index);
    }
  }

  // Promise chains that nobody waits for and that never handle a failure.
  for (const m of matches(bare, /\.then\s*\(/g)) {
    let at = m.index;
    let handled = false;
    let first = true;
    while (!handled) {
      const step = bare.slice(at, at + 200).match(/^\s*\.\s*(\w+)\s*\(/);
      if (!step) break;
      const open = at + step[0].length - 1;
      const end = closing(bare, open);
      if (end < 0) { handled = true; break; }
      if (step[1] === 'catch' || (step[1] === 'then' && commas(bare, open, end).some((c) => bare.slice(c + 1, end).trim()))) handled = true;
      at = end + 1;
      first = false;
    }
    if (handled || first) continue;
    // Walk back to the start of the statement.
    let i = m.index - 1;
    for (let depth = 0, steps = 0; i >= 0 && steps < 3000; i--, steps++) {
      const c = bare[i]!;
      if (')]}'.includes(c)) depth++;
      else if ('([{'.includes(c)) { if (depth === 0) break; depth--; } else if (depth === 0 && (c === ';' || (c === '\n' && !/^\s*\./.test(bare.slice(i + 1, i + 60))))) break;
    }
    const statement = bare.slice(i + 1, m.index).trim();
    if (!/^(?:void\s+)?[\w$.]+\s*\(/.test(statement) || /^(?:return|await|export|yield)\b/.test(statement) || !['{', ';', '\n', undefined].includes(bare[i])) continue;
    // An earlier .then in the same chain was already judged.
    if (/\)\s*\.then\s*\(/.test(statement)) continue;
    report({
      title: 'Promise failure is not handled', severity: 'Low', category: 'Logic/Edge Cases', cwe: 'CWE-755', confidence: 64,
      explanation: 'The chain has no catch, so a failed call becomes an unhandled rejection. In Node.js that stops the whole process by default.',
      recommendation: 'End the chain with catch, or use await inside try.', example: 'loadOrders().then(setOrders).catch((err) => setError(err));',
    }, i + 1 + (bare.slice(i + 1).match(/^\s*/)?.[0].length ?? 0));
  }
}

// ---------- Uploads ----------

const UPLOAD_TYPE: Meta = {
  title: 'Uploaded files are not checked by type', severity: 'High', category: 'Security', cwe: 'CWE-434', confidence: 72,
  explanation: 'Any file is accepted, including HTML pages and scripts. If uploads can be opened from your site, a visitor\'s browser or your server may run them.',
  recommendation: 'Accept only listed extensions and types, store files under a generated name, and keep them outside the web root.',
  example: "const upload = multer({\n  dest: UPLOADS,\n  limits: { fileSize: 5 * 1024 * 1024, files: 1 },\n  fileFilter: (_req, file, cb) => cb(null, ['image/png', 'image/jpeg'].includes(file.mimetype)),\n});",
};
const UPLOAD_SIZE: Meta = {
  title: 'Uploads have no size limit', severity: 'Medium', category: 'Security', cwe: 'CWE-770', confidence: 78,
  explanation: 'One very large file can fill the disk or memory and take the server down.', recommendation: 'Set a file size and file count limit.', example: UPLOAD_TYPE.example!,
};

function uploads({ path, code, bare, report }: Ctx): void {
  if (JS.test(path)) {
    const checksType = /mimetype|fileTypeFrom|\.type\s*(?:[!=]==?|\.startsWith)|extname\(/.test(code);
    for (const m of matches(bare, /\bmulter\s*\(/g)) {
      const open = m.index + m[0].length - 1;
      const end = closing(bare, open);
      const options = end < 0 ? '?' : bare.slice(open + 1, end).trim();
      // Options kept in a variable cannot be judged here.
      if (options && !options.startsWith('{')) continue;
      if (!/\bfileFilter\b/.test(options) && !checksType) report(UPLOAD_TYPE, m.index);
      if (!/\blimits\b/.test(options)) report(UPLOAD_SIZE, m.index);
    }
    if (/express-fileupload/.test(code)) {
      for (const m of matches(bare, /\bfile[uU]pload\s*\(([^()]{0,300})\)/g)) if (!/\blimits\b/.test(m[1]!)) report(UPLOAD_SIZE, m.index);
    }
    if (/\b(?:writeFile|createWriteStream|put|upload)\s*\(/.test(bare) && !checksType) {
      for (const m of matches(code, /\bformData\.get\(\s*["'](?:file|image|avatar|photo|document|attachment|upload)["']\s*\)/gi)) report({ ...UPLOAD_TYPE, confidence: 62 }, m.index);
    }
  } else if (/\.php$/i.test(path)) {
    if (!/pathinfo|finfo|mime_content_type|getimagesize|in_array/.test(code)) for (const m of matches(code, /\bmove_uploaded_file\s*\(/g)) report({ ...UPLOAD_TYPE, example: "$ext = strtolower(pathinfo($_FILES['photo']['name'], PATHINFO_EXTENSION));\nif (!in_array($ext, ['png', 'jpg'], true)) exit('Not allowed');\nmove_uploaded_file($_FILES['photo']['tmp_name'], $dir . '/' . bin2hex(random_bytes(16)) . '.' . $ext);" }, m.index);
  } else if (/\.py$/i.test(path) && !/secure_filename|allowed_file|ALLOWED_EXT/i.test(code)) {
    for (const m of matches(code, /\.save\([^\n]{0,160}\.filename\b/g)) report({ ...UPLOAD_TYPE, example: "ext = file.filename.rsplit('.', 1)[-1].lower()\nif ext not in {'png', 'jpg'}:\n    abort(400)\nfile.save(os.path.join(UPLOADS, f'{uuid4()}.{ext}'))" }, m.index);
  }
}

// ---------- Firestore rules ----------

function firestoreRules({ code, report }: Ctx): void {
  const functions = [...code.matchAll(/\bfunction\s+(\w+)\s*\([^)]*\)\s*\{([^}]*)\}/g)].map((m) => [m[1]!, m[2]!] as const);
  const expand = (text: string, depth = 0): string => (depth > 2 ? text : text + functions.filter(([name]) => new RegExp(`\\b${name}\\s*\\(`).test(text)).map(([, body]) => expand(body, depth + 1)).join(' '));
  for (const m of matches(code, /\ballow\s+([\w\s,]+?)\s*:\s*if\s+([^;]{1,2000});/g)) {
    const condition = m[2]!.trim();
    if (!/\b(?:write|create|update)\b/.test(m[1]!) || /^(?:true|false)$/.test(condition) || /^request\.auth\s*!=\s*null$/.test(condition)) continue;
    if (/hasOnly|hasAll|affectedKeys|\bis\s+(?:string|number|int|bool|list|map|timestamp)\b|\.size\(\)|\.matches\(/.test(expand(condition))) continue;
    report({
      title: 'Rules do not check the fields that are written', severity: 'Medium', category: 'Security', cwe: 'CWE-20', confidence: 72,
      explanation: 'The rule decides who may write, but not what. A signed-in user can add fields such as role or balance, or save very large or wrongly typed values.',
      recommendation: 'List the allowed fields and check their types and sizes.', example: "allow create: if request.auth.uid == request.resource.data.userId\n  && request.resource.data.keys().hasOnly(['userId', 'title'])\n  && request.resource.data.title is string && request.resource.data.title.size() <= 200;",
    }, m.index);
  }
}

export function scanLogic(file: SourceFile): RawFinding[] {
  if (!isAuditable(file)) return [];
  const rules = file.path.endsWith('.rules');
  const js = JS.test(file.path);
  if (!rules && !js && !/\.(?:php|py)$/i.test(file.path)) return [];
  const code = maskComments(file.path, file.content);
  const lineOf = lineFinder(file.content);
  const findings: RawFinding[] = [];
  const counts = new Map<string, number>();
  const ctx: Ctx = {
    path: file.path, code, bare: js ? maskStrings(code) : code, lineOf,
    report: (meta, index) => {
      const n = (counts.get(meta.title) ?? 0) + 1;
      counts.set(meta.title, n);
      const line = lineOf(index);
      if (n <= MAX_REPORTS && !findings.some((f) => f.title === meta.title && f.line === line)) findings.push(finding(meta, file.path, line));
    },
  };
  if (rules) firestoreRules(ctx);
  else {
    uploads(ctx);
    if (js) flow(ctx);
    if (JSX.test(file.path) && /<[A-Za-z>]|\buse(?:Layout)?Effect\b/.test(code)) react(ctx);
  }
  return findings;
}

// ---------- Whole routes: what the caller sends, and where it ends up ----------

export interface ProjectInfo {
  /** Express 4 does not forward errors from async handlers. */
  express4: boolean;
}
export function projectInfo(files: SourceFile[]): ProjectInfo {
  const major = files.filter((f) => /(?:^|\/)package\.json$/.test(f.path)).map((f) => f.content.match(/"express"\s*:\s*"[^\d"]*(\d+)/)?.[1]).find(Boolean);
  return { express4: major !== undefined && Number(major) < 5 && !files.some((f) => /express-async-errors|express-async-handler/.test(f.content)) };
}

const escape = (s: string) => s.replace(/[$]/g, '\\$&');
const SOURCE = String.raw`\b(?:req|request)\.(?:body|query|params|headers|cookies)\b`;

/** Names of variables that hold request data. */
function taintedNames(code: string): string[] {
  const names = new Set<string>();
  for (const m of code.matchAll(new RegExp(String.raw`\b(?:const|let|var)\s+(\w+)\s*(?::\s*[\w<>[\]| ]{1,40})?=\s*(?:await\s+)?(?:String\(|decodeURIComponent\(|\x60?\$?\{?)?\s*${SOURCE}`, 'g'))) names.add(m[1]!);
  for (const m of code.matchAll(new RegExp(String.raw`\{([^{}]{1,300})\}\s*=\s*(?:await\s+)?(?:${SOURCE}|(?:req|request)\.json\(\))`, 'g'))) {
    for (const part of m[1]!.split(',')) {
      const name = part.match(/^\s*\w+\s*:\s*(\w+)/)?.[1] ?? part.match(/^\s*(?:\.\.\.)?(\w+)/)?.[1];
      if (name) names.add(name);
    }
  }
  for (const m of code.matchAll(/\b(?:const|let)\s+(\w+)\s*=\s*[\w.]*searchParams\.get\(/g)) names.add(m[1]!);
  return [...names];
}

const OWNER_FIELD = /^(?:user_?id|owner_?id|uid|account_?id|customer_?id)$/i;
const COUNT_FIELD = 'quantity|qty|count|amount|units|points|credits|seats|tickets';
const MONEY_PATH = /(?:pay(?:ment)?s?|charges?|orders?|checkout|purchases?|transfers?|withdraw(?:al)?s?|deposits?|refunds?|top-?up|invoices?|subscriptions?|bookings?|reservations?|redeem)(?:\/|$)/i;

export function scanRouteLogic(routes: Route[], info: ProjectInfo): RawFinding[] {
  const findings: RawFinding[] = [];
  for (const route of routes) {
    const r = route.impl ? { ...route, handler: route.impl.code, file: route.impl.file, line: route.impl.line, inline: true } : route;
    if (r.method === 'PAGE' || !r.inline || !JS.test(r.file)) continue;
    // Keep to this route's own call, since the text runs on to the next route.
    const wide = maskStrings(r.handler);
    const isCall = /^[\w.]*\.\w+\(/.test(wide);
    const callEnd = isCall ? closing(wide, wide.indexOf('(')) : -1;
    const code = callEnd > 0 ? r.handler.slice(0, callEnd + 1) : r.handler;
    const bare = callEnd > 0 ? wide.slice(0, callEnd + 1) : wide;
    const name = `${r.method} ${r.path}`;
    const lineOf = lineFinder(code);
    const report = (meta: Meta, index: number) => findings.push(finding(meta, r.file, r.line + lineOf(index) - 1));
    const names = taintedNames(code);
    const input = [SOURCE + String.raw`\??[.[]`, ...names.map((n) => String.raw`\b${escape(n)}\b(?!\s*:)`)].join('|');
    const sink = (call: string, gap = String.raw`[^;\n]{0,160}?`) => code.match(new RegExp(String.raw`${call}\(\s*${gap}(?:${input})`));

    const http = sink(String.raw`(?<![\w.])(?:fetch|axios(?:\.\w+)?|got(?:\.\w+)?|needle(?:\.\w+)?|request(?:\.\w+)?)`, String.raw`(?:\x60\$\{\s*|\{\s*url\s*:\s*|new URL\(\s*)?`);
    if (http && !/allow(?:ed|list)|whitelist|\.host(?:name)?\b|(?:safe|valid\w*)_?ur[li]/i.test(code)) {
      report({ title: 'Server requests a URL chosen by the caller', severity: 'High', category: 'Security', cwe: 'CWE-918', confidence: 80,
        explanation: 'The address comes from the request and is not checked against a list. Attackers can make the server call internal addresses, such as cloud metadata services.',
        recommendation: 'Allow only listed hosts over HTTPS, and refuse redirects.', example: "const target = new URL(String(req.body.url));\nif (target.protocol !== 'https:' || !ALLOWED_HOSTS.has(target.hostname)) return res.status(400).end();\nconst reply = await fetch(target, { redirect: 'error' });" }, http.index!);
    }
    const file = sink(String.raw`\b(?:path\.(?:join|resolve)|(?:readFile|writeFile|unlink|readdir|rm)(?:Sync)?|createReadStream|createWriteStream|sendFile|download)`);
    if (file && !/\.startsWith\(|basename\(|path\.relative\(/.test(code)) {
      report({ title: 'File path taken from the request', severity: 'High', category: 'Security', cwe: 'CWE-22', confidence: 80,
        explanation: 'A value such as ../../.env can point the server at files outside the intended folder.', recommendation: 'Resolve the path, then confirm it is still inside the allowed folder.',
        example: "const full = path.resolve(UPLOADS, req.params.file);\nif (!full.startsWith(UPLOADS + path.sep)) return res.status(400).end();\nres.sendFile(full);" }, file.index!);
    }
    const shell = sink(String.raw`(?:(?<![\w.])|\b(?:child_process|cp)\.)(?:exec|execSync)`);
    if (shell) {
      report({ title: 'Request data runs as a shell command', severity: 'Critical', category: 'Security', cwe: 'CWE-78', confidence: 90,
        explanation: 'The caller controls part of a command line, so they can run any program on the server.', recommendation: 'Use execFile with a fixed program and an argument list, and check each value.',
        example: "execFile('convert', [inputPath, outputPath], callback);" }, shell.index!);
    }

    const fields = r.bodyFields ?? [];
    const owner = fields.find((f) => OWNER_FIELD.test(f)) ?? code.match(/\breq\.query\??\.(user_?id|owner_?id|uid|account_?id|customer_?id)\b/i)?.[1];
    if (owner && !PUBLIC_ROUTE.test(r.path) && !new RegExp(String.raw`\b${owner}\s*[!=]==?\s*(?:req|request|session|user|res)\b|(?:user|auth|session)\??\.\w+\s*[!=]==?\s*(?:req\.\w+\.)?${owner}\b`).test(code)) {
      report({ title: `User ID taken from the request on ${name}`, severity: 'High', category: 'Security', cwe: 'CWE-639', confidence: r.authHint ? 74 : 68,
        explanation: `The handler acts for whichever user the caller names in ${owner}. Anyone can put another person's ID there.`, recommendation: 'Use the ID from the verified session or token, and ignore the one in the request.',
        example: 'const userId = req.user.id; // set by your auth middleware\nconst orders = await db.order.findMany({ where: { userId }, take: 50 });' }, Math.max(0, code.search(new RegExp(String.raw`\b${owner}\b`))));
    }

    const write = r.method !== 'GET';
    if (write && !/\.positive\(|\.nonnegative\(|\.min\(|\.gte?\(|Math\.(?:max|abs)\(|isPositive|[sS]chema\b/.test(code)) {
      const item = String.raw`(?:[\w$]+\??\.){0,3}(?:${COUNT_FIELD})\b`;
      const math = bare.match(new RegExp(String.raw`(?:\*|[+-]=|(?<![=<>])\s[-+])\s*(?:Number\(|parse(?:Int|Float)\()?\s*${item}|\b${item}\)?\s*\*|\b(?:increment|decrement)\s*:\s*${item}`, 'i'));
      const guarded = new RegExp(String.raw`\b(?:${COUNT_FIELD})\)?\s*(?:<=?|>=?)\s*[\d(]|\b\d+\s*(?:<=?|>=?)\s*(?:[\w$]+\.)*(?:${COUNT_FIELD})\b`, 'i').test(bare);
      const fromCaller = fields.some((f) => new RegExp(`^(?:${COUNT_FIELD}|items|lines|products|cart)$`, 'i').test(f));
      if (math && !guarded && fromCaller) {
        report({ title: `Zero or negative amounts are accepted on ${name}`, severity: 'High', category: 'Logic/Edge Cases', cwe: 'CWE-1284', confidence: 72,
          explanation: 'A number from the request is used in a calculation without checking that it is above zero. A quantity of -5 can lower a total, add stock or raise a balance.',
          recommendation: 'Accept only whole numbers in a sensible range, and answer 400 otherwise.', example: 'const quantity = Number(req.body.quantity);\nif (!Number.isInteger(quantity) || quantity < 1 || quantity > 100) {\n  return res.status(400).json({ error: \'Quantity must be 1 to 100\' });\n}' }, math.index!);
      }
    }

    const money = MONEY_PATH.test(r.path) || /\b(?:charges|paymentIntents|refunds|transfers)\.create\b|\bbalance\b/.test(bare);
    if (r.method === 'POST' && money && !PUBLIC_ROUTE.test(r.path) && !/idempoten|request_?id|dedup|\bunique\b|on\s*conflict|P2002|already|existing/i.test(code)) {
      report({ title: `Submitting twice may be processed twice on ${name}`, severity: 'Medium', category: 'Logic/Edge Cases', cwe: 'CWE-837', confidence: 62,
        explanation: 'Nothing recognizes a repeated request. A double-click, a browser retry or a slow network can charge the customer or create the record twice.',
        recommendation: 'Have the client send a unique key per attempt, store it with a unique constraint, and return the first result for repeats.',
        example: "const key = req.get('Idempotency-Key');\nif (!key) return res.status(400).end();\nawait stripe.paymentIntents.create({ amount, currency }, { idempotencyKey: key });" }, 0);
    }

    if (info.express4 && isCall && /\basync\b/.test(bare) && /\bawait\b/.test(bare) && !/\btry\b|\.catch\s*\(|(?:async\w*|catch\w*|wrap\w*)\s*\(\s*async\b/i.test(bare)) {
      report({ title: `Errors are not handled on ${name}`, severity: 'Medium', category: 'Logic/Edge Cases', cwe: 'CWE-755', confidence: 76,
        explanation: 'This project uses Express 4, which does not catch errors from async handlers. A failed query leaves the caller waiting and can stop the server.',
        recommendation: 'Wrap the body in try and pass errors to next, or upgrade to Express 5.', example: "router.get('/orders', async (req, res, next) => {\n  try {\n    res.json(await listOrders(req.user.id));\n  } catch (err) {\n    next(err);\n  }\n});" }, 0);
    }

    const reply = String.raw`(?:\bres(?:\.status\(\d+\))?\.(?:json|send)|\b(?:NextResponse|Response)\.json)\(\s*`;
    const fake = code.match(new RegExp(String.raw`${reply}(?:\[\s*\]\s*\)|(?:\{\s*\w+\s*:\s*)?(?:mock|dummy|fake|sample|placeholder)\w*|\[\s*\{[^{}]{1,300}\}\s*,\s*\{[^{}]{1,300}\})|\breturn\s+\[\s*\]\s*;`, 'i'));
    if (fake && !/\bawait\b/.test(bare)) {
      report({ title: `Made-up response on ${name}`, severity: 'Medium', category: 'AI-Generated Smells', cwe: null, confidence: 78,
        explanation: 'The route always answers with fixed or empty data and never reads a database. It looks finished in a demo, but real data will not appear.',
        recommendation: 'Load the data from your database, or return 501 until the route is ready.', example: "res.json(await db.product.findMany({ take: 50 }));" }, fake.index!);
    }
  }
  return findings;
}
