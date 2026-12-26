import type { Endpoint, FullScan } from '../../types';
import { apiRoutes, body, groupName, isAdmin, isLogin, needsSignIn } from './shared';

const SCHEMA = 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json';
const script = (...exec: string[]) => [{ listen: 'test', script: { type: 'text/javascript', exec } }];

function request(e: Endpoint) {
  const params = [...e.path.matchAll(/:(\w+)/g)].map((m) => m[1]!);
  const hasBody = e.method !== 'GET' && e.method !== 'DELETE';
  const signIn = needsSignIn(e);
  return {
    name: `${e.method} ${e.path}`,
    event: script(
      "pm.test('No server error', () => pm.expect(pm.response.code).to.be.below(500));",
      ...(isLogin(e) ? ["const reply = pm.response.headers.get('Content-Type')?.includes('json') ? pm.response.json() : {};", '// Later requests use the token from this reply.', 'const token = reply.token ?? reply.accessToken ?? reply.access_token;', "if (token) pm.collectionVariables.set('authToken', token);"] : []),
    ),
    request: {
      method: e.method,
      description: `Defined in ${e.file}:${e.line}. ${e.authHint ? 'A sign-in check was seen in the code.' : signIn ? 'No sign-in check was seen in the code. Send it without a token to find out.' : 'Looks public.'}`,
      // Requests that need sign-in inherit the collection token.
      ...(signIn ? isAdmin(e) ? { auth: { type: 'bearer', bearer: [{ key: 'token', value: '{{adminToken}}', type: 'string' }] } } : {} : { auth: { type: 'noauth' } }),
      header: [{ key: 'Accept', value: 'application/json' }, ...(hasBody ? [{ key: 'Content-Type', value: 'application/json' }] : [])],
      url: {
        raw: `{{baseUrl}}${e.path}`, host: ['{{baseUrl}}'], path: e.path.split('/').filter(Boolean),
        ...(params.length ? { variable: params.map((key) => ({ key, value: '1', description: 'Replace with a real ID' })) } : {}),
      },
      ...(hasBody ? { body: { mode: 'raw', raw: JSON.stringify(body(e), null, 2), options: { raw: { language: 'json' } } } } : {}),
    },
    response: [],
  };
}

/** A Postman v2.1 collection: one folder per feature, made-up payloads, tokens as variables. */
export function buildPostman({ summary: s, details: d }: FullScan) {
  const folders = new Map<string, ReturnType<typeof request>[]>();
  // Sign-in first, so a full run has a token for the rest.
  for (const e of [...apiRoutes(d.endpoints)].sort((a, b) => Number(isLogin(b)) - Number(isLogin(a)))) {
    const name = groupName(e);
    folders.set(name, [...(folders.get(name) ?? []), request(e)]);
  }
  return {
    info: { name: `${s.projectName} API`, description: 'Made by CodeSentinel AI from the routes found in the code. Set baseUrl and authToken in the Variables tab. Payloads are made up.', schema: SCHEMA },
    auth: { type: 'bearer', bearer: [{ key: 'token', value: '{{authToken}}', type: 'string' }] },
    variable: [{ key: 'baseUrl', value: 'http://localhost:3000' }, { key: 'authToken', value: '' }, { key: 'adminToken', value: '' }],
    item: [...folders].map(([name, item]) => ({ name, item })),
  };
}
