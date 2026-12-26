import type { SourceFile } from './fileFilter.js';
import { closing, commas, lineFinder, maskComments, maskStrings } from '../utils/sourceText.js';

/** Finds the requests that frontend code sends, whichever HTTP helper it uses. */
const JS = /\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/i;
const NOT_APP_CODE = /(?:^|\/)(?:tests?|__tests__|e2e|cypress|mocks?|__mocks__|fixtures|scripts)\/|\.(?:test|spec|stories|d)\.|\.config\.\w+$/i;
const SERVER_OBJECT = /^(?:app|router|server|fastify|express|\w*[rR]outer|\w*Routes|route|cy|page|params|searchParams|map|cache|headers|formData|localStorage|sessionStorage|cookies|request|req|test|supertest|agent)$/;
const HTTP_OBJECT = /axios|api|http|client|request|^ky$|^got$|^\$$|instance|rest|service|fetcher/i;
const HTTP_CALL = /fetch|^axios$|request|useSWR|^ky$|^got$|^\$?ajax$|^(?:call|use|send|post|get)?api\w*$|^http\w*$/i;
/** Stands for a value that is only known at run time. */
const HOLE = '\u0001';
const MAX_CALLS = 5000;

export interface ApiCall {
  /** `*` when the method is decided at run time. */
  method: string;
  /** Path segments. ":p" marks a run-time value. */
  segments: string[];
  /** Known part of the base address, such as "/api". */
  prefix: string[];
  file: string;
  line: number;
  /** Body fields, when the body is written out or built from a form in the same file. */
  fields: string[];
  /** True when `fields` lists the whole body. */
  exact: boolean;
}

export const segmentsOf = (p: string): string[] => p.split('/').filter(Boolean);

/** Text of a string, template or concatenation, with a hole for each run-time value. */
function textOf(expr: string, constants: Map<string, string>, depth = 0): string | null {
  const bare = maskStrings(expr);
  const parts: string[] = [];
  let from = 0;
  let level = 0;
  for (let i = 0; i <= expr.length; i++) {
    const c = bare[i];
    if (c === '(' || c === '[' || c === '{') level++;
    else if (c === ')' || c === ']' || c === '}') level--;
    if (i === expr.length || (c === '+' && level === 0)) { parts.push(expr.slice(from, i).trim()); from = i + 1; }
  }
  let known = false;
  const text = parts.map((part) => {
    const quoted = part.match(/^(["'`])([\s\S]*)\1$/);
    if (quoted) {
      known = true;
      if (quoted[1] !== '`') return quoted[2]!;
      let out = '';
      const body = quoted[2]!;
      for (let i = 0; i < body.length; i++) {
        if (body[i] !== '$' || body[i + 1] !== '{') { out += body[i]; continue; }
        const end = closing(body, i + 1, 500);
        if (end < 0) return out + HOLE;
        const name = body.slice(i + 2, end).trim();
        out += depth < 3 && constants.has(name) ? textOf(constants.get(name)!, constants, depth + 1) ?? HOLE : HOLE;
        i = end;
      }
      return out;
    }
    if (depth < 3 && constants.has(part)) {
      const value = textOf(constants.get(part)!, constants, depth + 1);
      if (value !== null) { known = true; return value; }
    }
    // `env.API_URL || 'http://localhost:4000/api'`: the fallback shows the shape of the address.
    const fallback = part.match(/(?:\|\||\?\?)\s*(["'])([^"']*)\1\s*\)?$/);
    if (fallback) { known = true; return fallback[2]!; }
    return HOLE;
  }).join('');
  return known ? text : null;
}

/** Path of a request to this project's own backend, or null for other sites and unreadable addresses. */
function ownPath(text: string): { segments: string[]; anchored: boolean } | null {
  let t = text;
  let anchored = false;
  const local = t.match(/^(?:https?|wss?):\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?::(?:\d+|\u0001))?/);
  if (local) { t = t.slice(local[0].length); anchored = true; }
  else if (/^[a-z]+:|^\/\//i.test(t)) return null;
  else if (t.startsWith(HOLE)) {
    if (t[1] !== '/') return null;
    t = t.slice(1);
    anchored = true;
  }
  if (!t.startsWith('/')) return null;
  t = t.split(/[?#]/)[0]!;
  const segments = segmentsOf(t).map((s) => (s === HOLE ? ':p' : s.includes(HOLE) ? (s.startsWith(HOLE) ? ':p' : s.replace(/\u0001/g, '')) : s));
  if (!segments.length || segments.every((s) => s === ':p') || segments.some((s) => !/^:?[\w.~%@-]+$/.test(s)) || /\.(?:json|png|jpe?g|svg|css|js|html?|txt|xml|ico|webp|mp4|pdf|wasm)$/i.test(segments.at(-1)!)) return null;
  return { segments, anchored };
}

/** Names of the keys in an object literal, and whether that is all of them. */
function keysOf(expr: string): { fields: string[]; exact: boolean } | null {
  const text = expr.trim();
  const bare = maskStrings(text);
  if (!bare.startsWith('{')) return null;
  const end = closing(bare, 0);
  if (end < 0) return null;
  const cuts = [0, ...commas(bare, 0, end), end];
  const fields: string[] = [];
  let exact = true;
  for (let i = 0; i + 1 < cuts.length; i++) {
    const part = text.slice(cuts[i]! + 1, cuts[i + 1]).trim();
    if (!part) continue;
    const key = part.match(/^(?:["'](\w+)["']|(\w+))\s*(?::|$)/);
    if (key) fields.push((key[1] ?? key[2])!);
    else exact = false;
  }
  return { fields, exact };
}

interface Helpers {
  /** Base path by name of the axios instance or wrapper function. */
  bases: Map<string, string[]>;
}

/** Shared HTTP helpers: axios.create({ baseURL }) and functions that put a base address in front of a path. */
function findHelpers(files: { path: string; code: string }[]): Helpers {
  const bases = new Map<string, string[]>();
  const set = (name: string, text: string | null) => {
    if (!text) return;
    const path = text.replace(/^(?:https?:\/\/[^/]*|\u0001)/, '').split(/[?#\u0001]/)[0]!;
    bases.set(name, segmentsOf(path));
  };
  for (const { code } of files) {
    if (!/baseURL|prefixUrl|fetch\s*\(|axios/.test(code)) continue;
    const constants = constantsOf(code);
    for (const m of code.matchAll(/\b(?:const|let|var)\s+(\w+)[^=\n]{0,80}=\s*(?:axios|ky|got)\.(?:create|extend)\s*\(\s*\{/g)) {
      const options = code.slice(m.index + m[0].length, m.index + m[0].length + 800);
      const base = options.match(/\b(?:baseURL|prefixUrl)\s*:\s*([^,\n}]+)/)?.[1];
      set(m[1]!, base ? textOf(base.trim(), constants) ?? HOLE : HOLE);
    }
    const global = code.match(/\baxios\.defaults\.baseURL\s*=\s*([^;\n]+)/)?.[1];
    if (global) set('axios', textOf(global.trim(), constants));
    for (const m of code.matchAll(/(?:\bfunction\s+(\w+)|\b(?:const|let)\s+(\w+)\s*=\s*(?:async\s*)?(?=[(<]))[^{;]{0,300}?\(\s*(\w+)\s*[:,)=]/g)) {
      const body = code.slice(m.index, m.index + 1500);
      const call = body.match(new RegExp(`\\b(?:fetch|axios(?:\\.\\w+)?)\\(\\s*(?:(\`[^\`]*\\$\\{\\s*${m[3]}\\s*\\}[^\`]*\`)|([\\w.]+)\\s*\\+\\s*${m[3]}\\b)`));
      if (call) set((m[1] ?? m[2])!, call[1] ? textOf(call[1], constants) : constants.has(call[2]!) ? textOf(call[2]!, constants) : HOLE);
    }
  }
  return { bases };
}

function constantsOf(code: string): Map<string, string> {
  const found = new Map<string, string>();
  for (const m of code.matchAll(/\b(?:const|let|var)\s+(\w+)(?:\s*:\s*string)?\s*=\s*([^;\n]{1,300})/g)) if (!found.has(m[1]!) && /["'`]/.test(m[2]!)) found.set(m[1]!, m[2]!.trim());
  return found;
}

/** Constants such as API_URL that other files import. */
function sharedConstants(files: { code: string }[]): Map<string, string> {
  const found = new Map<string, string>();
  for (const { code } of files) for (const m of code.matchAll(/\bexport\s+const\s+([A-Z][A-Z0-9_]+)(?:\s*:\s*string)?\s*=\s*([^;\n]{1,300})/g)) if (/["'`]/.test(m[2]!)) found.set(m[1]!, m[2]!.trim());
  return found;
}

export function extractApiCalls(input: SourceFile[], forms: Map<string, string[]> = new Map()): ApiCall[] {
  const files = input.filter((f) => JS.test(f.path) && !NOT_APP_CODE.test(f.path)).map((f) => ({ path: f.path, code: maskComments(f.path, f.content) }));
  const { bases } = findHelpers(files);
  const shared = sharedConstants(files);
  const calls: ApiCall[] = [];
  for (const { path, code } of files) {
    if (!/["'`][^"'`\n]*\//.test(code)) continue;
    const constants = new Map([...shared, ...constantsOf(code)]);
    let bare: string | null = null;
    let lineOf: ((i: number) => number) | null = null;
    for (const m of code.matchAll(/(?<![\w$.])((?:[\w$]+\??\.)*[\w$]+)\s*(?:<[^()\n]{0,120}>)?\s*\(/g)) {
      const names = m[1]!.replace(/\?/g, '').split('.');
      const last = names.at(-1)!;
      const owner = names.at(-2);
      const verb = /^(get|post|put|patch|delete|del)$/.exec(last)?.[1];
      let method: string | null = null;
      let helper: string | undefined;
      if (verb && owner) {
        if (SERVER_OBJECT.test(owner) || !(bases.has(owner) || HTTP_OBJECT.test(owner))) continue;
        method = verb === 'del' ? 'DELETE' : verb.toUpperCase();
        helper = owner;
      } else if (bases.has(last) || HTTP_CALL.test(last)) {
        if (/\bfunction\s*$/.test(code.slice(Math.max(0, m.index - 12), m.index))) continue;
        helper = last;
      } else continue;
      bare ??= maskStrings(code);
      if (bare[m.index] === ' ') continue;
      const open = m.index + m[0].length - 1;
      const end = closing(bare, open, 4000);
      if (end < 0) continue;
      const cuts = [open, ...commas(bare, open, end), end];
      const args = cuts.slice(0, -1).map((c, i) => code.slice(c + 1, cuts[i + 1]).trim());
      let url = args[0] ?? '';
      let options = args[1] ?? '';
      if (url.startsWith('{')) {
        // axios({ url, method, data }) and $.ajax({ url, type, data })
        options = url;
        url = url.match(/\burl\s*:\s*((?:`[^`]*`|"[^"]*"|'[^']*'|[^,}])+)/)?.[1]?.trim() ?? '';
      }
      const text = url ? textOf(url, constants) : null;
      const target = text === null ? null : ownPath(text);
      if (!target) continue;
      if (!method) {
        const stated = options.match(/\b(?:method|type)\s*:\s*(?:["'`](\w+)["'`])?/);
        method = /useSWR/.test(last) ? 'GET' : stated ? stated[1]?.toUpperCase() ?? '*' : /(?:^|[{,\s])method\b/.test(options) || (options && !options.startsWith('{')) ? '*' : 'GET';
        if (!/^(?:GET|POST|PUT|PATCH|DELETE|\*)$/.test(method)) continue;
      }
      let payload = verb ? args[1] ?? '' : options.match(/\b(?:body|data|json)\s*:\s*(?:JSON\.stringify\(\s*)?([\s\S]+)/)?.[1] ?? '';
      const named = payload.match(/^(\w+)\b(?!\s*[.(])/)?.[1];
      if (named) payload = code.match(new RegExp(`\\b(?:const|let)\\s+${named}\\b[^=\\n]{0,80}=\\s*(\\{[\\s\\S]{0,1500})`))?.[1] ?? payload;
      const keys = method === 'GET' || !payload ? null : keysOf(payload);
      lineOf ??= lineFinder(code);
      calls.push({
        method, segments: target.segments, prefix: bases.get(helper) ?? [], file: path, line: lineOf(m.index),
        fields: keys?.fields ?? (payload && method !== 'GET' ? forms.get(path) ?? [] : []), exact: keys?.exact ?? false,
      });
      if (calls.length >= MAX_CALLS) return calls;
    }
  }
  return calls;
}
