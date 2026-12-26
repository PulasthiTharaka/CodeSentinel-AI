import type { Endpoint, FullScan } from '../types';
import { apiRoutes, groupName, needsSignIn, sampleValue } from './testPack/shared';

type Json = string | number | boolean | null | Json[] | { [key: string]: Json };

/** JSON strings are valid YAML, so project text can never change the structure of the file. */
function yaml(value: Json, indent = ''): string {
  if (Array.isArray(value)) return value.length ? value.map((v) => `\n${indent}- ${yaml(v, `${indent}  `).replace(/^\n\s*/, '')}`).join('') : ' []'.trim();
  if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value);
    return entries.length ? entries.map(([k, v]) => {
      const text = yaml(v, `${indent}  `);
      return `\n${indent}${/^[A-Za-z_][\w-]*$/.test(k) ? k : JSON.stringify(k)}:${text.startsWith('\n') ? '' : ' '}${text}`;
    }).join('') : '{}';
  }
  return JSON.stringify(value).replace(/[\u007f-\u009f\u2028\u2029\ufeff]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

/** Types guessed from the field name, the same way as in the generated tests. */
function schemaOf(field: string): Json {
  const sample = sampleValue(field);
  if (Array.isArray(sample)) return { type: 'array', items: {} };
  if (typeof sample === 'number') return { type: Number.isInteger(sample) ? 'integer' : 'number', examples: [sample] };
  if (typeof sample === 'boolean') return { type: 'boolean' };
  const format = /e-?mail/i.test(field) ? 'email' : /pass|pwd/i.test(field) ? 'password' : /date|birth|dob/i.test(field) ? 'date' : /url|link|website/i.test(field) ? 'uri' : null;
  return { type: 'string', ...(format ? { format } : {}), ...(sample === 'Sample text' ? {} : { examples: [String(sample)] }) };
}
const objectOf = (fields: string[], types = true): Json => ({ type: 'object', properties: Object.fromEntries(fields.map((f) => [f, types ? schemaOf(f) : {}])) });

/** Express, Next.js and Laravel parameters as {name}. Wildcards have no place in OpenAPI and become a parameter too. */
export function openApiPath(route: string): { path: string; params: string[] } {
  const params: string[] = [];
  const add = (name: string) => { let unique = name.replace(/\W/g, '') || 'param'; while (params.includes(unique)) unique += '2'; params.push(unique); return `{${unique}}`; };
  const path = `/${route.split('/').filter(Boolean).map((part) => {
    if (part.startsWith('*') || part === '(.*)') return add(part.slice(1) || 'path');
    return part.replace(/:([A-Za-z_]\w*)(?:\([^)]*\))?[?*+]?|\{([^}]+)\}/g, (_m, a?: string, b?: string) => add(a ?? b!)).replace(/[^\w.~!$&'()*+,;=:@%{}-]/g, (c) => encodeURIComponent(c));
  }).join('/')}`;
  return { path, params };
}

const ANSWER: Record<string, [string, string]> = { POST: ['201', 'Created'], DELETE: ['204', 'Deleted'] };

export function buildOpenApi({ summary: s, details: d }: FullScan): string {
  const paths: Record<string, Record<string, Json>> = {};
  const seenShape = new Map<string, string>();
  const ids = new Set<string>();
  const routes = apiRoutes(d.endpoints);
  for (const e of routes) {
    const { path: raw, params } = openApiPath(e.path);
    // /a/{id} and /a/{userId} are the same address, which OpenAPI allows only once.
    const shape = raw.replace(/\{[^}]+\}/g, '{}');
    const path = seenShape.get(shape) ?? raw;
    seenShape.set(shape, path);
    const names = path === raw ? params : [...path.matchAll(/\{([^}]+)\}/g)].map((m) => m[1]!);
    const method = e.method.toLowerCase();
    if (paths[path]?.[method]) continue;
    const secured = needsSignIn(e);
    const [code, meaning] = ANSWER[e.method] ?? ['200', 'OK'];
    const okCode = e.responseFields?.length && code === '204' ? '200' : code;
    let id = `${method}${raw.replace(/[{}]/g, '').split(/[^A-Za-z0-9]+/).filter(Boolean).map((p) => p[0]!.toUpperCase() + p.slice(1)).join('')}`;
    while (ids.has(id)) id += '_';
    ids.add(id);
    const operation: Record<string, Json> = {
      operationId: id, summary: `${e.method} ${e.path}`, tags: [groupName(e)],
      description: `Defined in ${e.file}, line ${e.line}.${secured && !e.authHint ? ' No sign-in check was seen in the code, although this route should have one.' : ''}${e.data?.length ? ` Uses: ${e.data.join(', ')}.` : ''}`,
      security: secured ? [{ bearerAuth: [] }] : [],
      ...(names.length ? { parameters: names.map((name) => ({ name, in: 'path', required: true, schema: { type: 'string' } })) } : {}),
      ...(e.method !== 'GET' && e.method !== 'DELETE' ? { requestBody: { required: Boolean(e.bodyFields?.length), content: { 'application/json': { schema: objectOf(e.bodyFields ?? []) } } } } : {}),
      responses: {
        [okCode]: { description: meaning, ...(okCode === '204' ? {} : { content: { 'application/json': { schema: e.responseFields?.length ? objectOf(e.responseFields, false) : {} } } }) },
        ...(e.bodyFields?.length ? { 400: { $ref: '#/components/responses/BadRequest' } } : {}),
        ...(secured ? { 401: { $ref: '#/components/responses/Unauthorized' }, 403: { $ref: '#/components/responses/Forbidden' } } : {}),
        ...(names.length ? { 404: { $ref: '#/components/responses/NotFound' } } : {}),
      },
    };
    (paths[path] ??= {})[method] = operation;
  }
  const note = (description: string): Json => ({ description, content: { 'application/json': { schema: { $ref: '#/components/schemas/Error' } } } });
  const doc: Json = {
    openapi: '3.1.0',
    info: { title: `${s.projectName} API`, version: '1.0.0', description: `Read from the source code by CodeSentinel AI. Field types are guessed from their names, so check them before you publish this file. ${Object.keys(paths).length} paths.` },
    servers: [{ url: d.live ? new URL(d.live.target).origin : 'http://localhost:3000' }],
    tags: [...new Set(routes.map(groupName))].map((name) => ({ name })),
    paths: paths as Json,
    components: {
      securitySchemes: { bearerAuth: { type: 'http', scheme: 'bearer' } },
      schemas: { Error: { type: 'object', properties: { error: {} } } },
      responses: { BadRequest: note('The request body is not valid.'), Unauthorized: note('Not signed in.'), Forbidden: note('Signed in, but not allowed.'), NotFound: note('There is no such record.') },
    },
  };
  return `${yaml(doc).trimStart()}\n`;
}
export type { Endpoint };
