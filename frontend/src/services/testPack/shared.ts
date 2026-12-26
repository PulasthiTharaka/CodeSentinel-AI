import type { Endpoint } from '../../types';

/** Route patterns. Keep in sync with backend/src/services/routeExtractor.ts. */
const PUBLIC = /(?:^|[/-])(?:log-?in|sign-?in|sign-?up|register|log-?out|sign-?out|forgot|reset|refresh|callback|oauth|google|github|webhooks?|health\w*|ping|csrf|contact|newsletter|subscribe)(?:[/-]|$)|^(?:\/api)?\/status$/i;
const LOGIN = /(?:log-?in|sign-?in|authenticate|token)(?:\/|$)/i;

export const isLogin = (e: Endpoint) => e.method === 'POST' && LOGIN.test(e.path);
export const isAdmin = (e: Endpoint) => /\/admin(?:\/|$)/i.test(e.path);
/** Sign-in is expected: seen in the code, or the route changes data or is for administrators. */
export const needsSignIn = (e: Endpoint) => !PUBLIC.test(e.path) && (e.authHint || isAdmin(e) || e.method !== 'GET');
/** DELETE comes last, so it does not remove the record other tests use. */
export const apiRoutes = (endpoints: Endpoint[]) => endpoints.filter((e) => /^(?:GET|POST|PUT|PATCH|DELETE)$/.test(e.method))
  .sort((a, b) => Number(a.method === 'DELETE') - Number(b.method === 'DELETE'));

/** Made-up request values by field name. No real person or card is used. */
export function sampleValue(field: string): unknown {
  if (/e-?mail/i.test(field)) return 'tester@example.com';
  if (/pass(?:word|wd)?|pwd/i.test(field)) return 'Test-Passw0rd!';
  if (/phone|mobile|tel$/i.test(field)) return '+15550100199';
  if (/price|amount|total|cost/i.test(field)) return 19.99;
  if (/qty|quantity|count|stock|age$|(?:^|_)id$|Id$/.test(field)) return 1;
  if (/date|birth|dob/i.test(field)) return '2027-03-15';
  if (/url|link|website/i.test(field)) return 'https://example.com';
  if (/zip|post_?code/i.test(field)) return '10001';
  if (/^(?:is|has)[A-Z_]|enabled|active/.test(field)) return true;
  if (/items|ids|tags|list/i.test(field)) return [];
  return 'Sample text';
}
/** A value of the wrong type or format, which validation should refuse. */
export function invalidValue(field: string): unknown {
  const good = sampleValue(field);
  if (typeof good === 'number') return 'not-a-number';
  if (typeof good === 'boolean') return 'maybe';
  if (Array.isArray(good)) return 'not-a-list';
  return /e-?mail/i.test(field) ? 'not-an-email' : /date|birth|dob/i.test(field) ? '2027-13-45' : { unexpected: true };
}
export const body = (e: Endpoint, value: (field: string) => unknown = sampleValue): Record<string, unknown> => Object.fromEntries((e.bodyFields ?? []).map((f) => [f, value(f)]));

export function groupName(e: Endpoint): string {
  if (e.module) return e.module;
  const route = e.path;
  const part = route.split('/').find((s) => s && !/^(?:api|v\d+|rest)$/i.test(s) && !s.startsWith(':'));
  return part ? part.replace(/[-_]+/g, ' ').replace(/^./, (c) => c.toUpperCase()) : 'General';
}

/** Routes or forms by feature, in the order in which the features first appear. */
export function byModule<T>(items: T[], nameOf: (item: T) => string): [module: string, items: T[]][] {
  const groups = new Map<string, T[]>();
  for (const i of items) groups.set(nameOf(i), [...(groups.get(nameOf(i)) ?? []), i]);
  return [...groups];
}

/** Project text enters generated files only as string literals, so it can never become code. */
export const literal = (value: unknown): string => JSON.stringify(value).replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');
