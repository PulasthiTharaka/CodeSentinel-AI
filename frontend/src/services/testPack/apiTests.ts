import type { Endpoint, FullScan } from '../../types';
import { apiRoutes, body, byModule, groupName, invalidValue, isAdmin, isLogin, literal, needsSignIn } from './shared';

const HEAD = `// API tests made by CodeSentinel AI from the routes found in the code.
//
// 1. Start your API with a test database. Never point these tests at production.
// 2. Run:  npx vitest run api-tests.spec.ts
//    One module:  npx vitest run api-tests.spec.ts -t "Orders:"
//    Jest: delete the import line below, then run  npx jest api-tests.spec.ts
//
// Settings are environment variables. Tests that need a missing one are skipped.
//   API_BASE_URL         where the API runs
//   API_TOKEN            token of a normal user
//   API_ADMIN_TOKEN      token of an administrator
//   API_TOKEN_NO_ACCESS  token of a second normal user, who owns nothing
//   API_RECORD_ID        ID of a record that belongs to the first user
//   API_EMAIL, API_PASSWORD   a test account, for the sign-in route
//   ALLOW_WRITES=1       also send POST, PUT, PATCH and DELETE requests
import { describe, expect, it } from 'vitest';

const env = process.env;
const BASE_URL = (env.API_BASE_URL ?? 'http://localhost:3000').replace(/\\/+$/, '');
const USER = env.API_TOKEN ?? '';
const ADMIN = env.API_ADMIN_TOKEN ?? '';
const STRANGER = env.API_TOKEN_NO_ACCESS ?? '';
const RECORD_ID = env.API_RECORD_ID ?? '';
const WRITES = env.ALLOW_WRITES === '1';
const UNKNOWN_ID = '999999999';

/** Runs the test only when everything it needs is set. */
const when = (...needs: unknown[]) => (needs.every(Boolean) ? it : it.skip);
const at = (path: string, id: string) => path.replace(/:\\w+/g, encodeURIComponent(id));

/** Change this if your API uses a cookie or another header. */
const signedIn = (token: string): Record<string, string> => (token ? { Authorization: \`Bearer \${token}\` } : {});

function call(method: string, path: string, options: { token?: string; body?: unknown } = {}): Promise<Response> {
  return fetch(BASE_URL + path, {
    method,
    redirect: 'manual',
    headers: { Accept: 'application/json', ...signedIn(options.token ?? ''), ...(options.body === undefined ? {} : { 'Content-Type': 'application/json' }) },
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });
}
`;

const code = (value: unknown) => JSON.stringify(value, null, 2).replace(/\n/g, '\n      ').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');

function test(needs: string[], name: string, method: string, path: string, options: string[], expected: number[]): string {
  return `  ${needs.length ? `when(${needs.join(', ')})` : 'it'}(${literal(name)}, async () => {
    const res = await call(${literal(method)}, ${path}${options.length ? `, { ${options.join(', ')} }` : ''});
    expect([${expected.join(', ')}]).toContain(res.status);
  });`;
}
const todo = (name: string) => `  it.todo(${literal(name)});`;

function loginSuite(e: Endpoint): string[] {
  const fields = e.bodyFields?.length ? e.bodyFields : ['email', 'password'];
  const user = fields.find((f) => /mail|user|login/i.test(f)) ?? 'email';
  const pass = fields.find((f) => /pass|pwd/i.test(f)) ?? 'password';
  const path = literal(e.path);
  const credentials = (u: string, p: string) => `body: { ${literal(user)}: ${u}, ${literal(pass)}: ${p} }`;
  return [
    test(['env.API_EMAIL', 'env.API_PASSWORD'], '200: signs in with correct details', e.method, path, [credentials('env.API_EMAIL', 'env.API_PASSWORD')], [200, 201, 204]),
    test([], '400: refuses an empty body', e.method, path, ['body: {}'], [400, 401, 422]),
    test([], '401: refuses a wrong password', e.method, path, [credentials("'nobody@example.com'", "'wrong-password'")], [400, 401, 403]),
    todo('403: a locked or unverified account cannot sign in'),
    test([], '404: unknown paths are not found', e.method, literal(`${e.path}/does-not-exist`), ['body: {}'], [404, 405]),
  ];
}

function suite(e: Endpoint): string {
  let tests: string[];
  if (isLogin(e)) tests = loginSuite(e);
  else {
    const write = e.method !== 'GET';
    const hasId = /:\w/.test(e.path);
    const fields = e.bodyFields?.length ?? 0;
    const secured = needsSignIn(e);
    const token = isAdmin(e) ? 'ADMIN' : 'USER';
    const gate = write ? ['WRITES'] : [];
    const access = secured ? [token] : [];
    const auth = secured ? [`token: ${token}`] : [];
    const sends = write && e.method !== 'DELETE';
    const payload = sends ? [`body: ${code(body(e))}`] : [];
    const path = (id: string) => (hasId ? `at(${literal(e.path)}, ${id})` : literal(e.path));
    const ok = write ? [200, 201, 202, 204] : [200];

    tests = [test([...gate, ...access, ...(hasId ? ['RECORD_ID'] : [])], `${ok[0]}: works with valid data`, e.method, path('RECORD_ID'), [...auth, ...payload], ok)];
    if (sends && fields) {
      const id = hasId ? path('RECORD_ID') : path('');
      const needs = [...gate, ...access, ...(hasId ? ['RECORD_ID'] : [])];
      tests.push(test(needs, '400: refuses an empty body', e.method, id, [...auth, 'body: {}'], [400, 422]));
      tests.push(test(needs, '400: refuses values of the wrong type', e.method, id, [...auth, `body: ${code(body(e, invalidValue))}`], [400, 422]));
    } else if (hasId) tests.push(test([...gate, ...access], '400: refuses a malformed ID', e.method, path("'not-a-valid-id'"), [...auth, ...payload], [400, 404, 422]));
    else tests.push(todo('400: add a request with invalid input. No input fields were detected'));

    tests.push(secured
      ? `${e.authHint ? '' : '  // No sign-in check was seen in the code. If this test fails, anyone can call the route.\n'}${test(gate, '401: refuses callers who are not signed in', e.method, path('UNKNOWN_ID'), payload, [401, 403])}`
      : todo('401: this route looks public. Confirm that it should be'));

    if (isAdmin(e)) tests.push(test([...gate, 'STRANGER'], '403: refuses users who are not administrators', e.method, path('UNKNOWN_ID'), ['token: STRANGER', ...payload], [403]));
    else if (secured && hasId) tests.push(test([...gate, 'STRANGER', 'RECORD_ID'], "403: refuses another user's record", e.method, path('RECORD_ID'), ['token: STRANGER', ...payload], [403, 404]));
    else tests.push(todo('403: decide which signed-in users must be refused here'));

    tests.push(hasId
      ? test([...gate, ...access], '404: reports an unknown ID', e.method, path('UNKNOWN_ID'), [...auth, ...payload], [404])
      : test(access, '404: unknown paths are not found', e.method, literal(`${e.path}/does-not-exist`), [...auth, ...(sends ? ['body: {}'] : [])], [400, 404, 405]));
  }
  return `describe(${literal(`${groupName(e)}: ${e.method} ${e.path}`)}, () => {\n${tests.join('\n')}\n});`;
}

/** Module names come from the project, so nothing in them may end the comment line. */
const comment = (text: string) => text.replace(/[^\w &-]/g, ' ').slice(0, 60);

/** A Vitest or Jest file with five kinds of test for every API route. */
export function buildApiTests({ details: d }: FullScan): string {
  const routes = apiRoutes(d.endpoints);
  const suites = routes.length ? byModule(routes, groupName).map(([module, list]) => `// ---------- ${comment(module)} (${list.length}) ----------\n\n${list.map(suite).join('\n\n')}`).join('\n\n') : "it.todo('No API routes were detected. Add your first test here');";
  return `${HEAD}\n${suites}\n`;
}
