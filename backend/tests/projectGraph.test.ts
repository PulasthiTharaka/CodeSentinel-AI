import { describe, expect, it } from 'vitest';
import { extractApiCalls } from '../src/services/apiCalls.js';
import { mapModules } from '../src/services/modules.js';
import { buildGraph } from '../src/services/projectGraph.js';
import { detectStack } from '../src/services/projectReport.js';
import { extractForms, extractRoutes } from '../src/services/routeExtractor.js';
import { fullStack } from './fixtures/fullStack.js';

const file = (path: string, content: string) => ({ path, content });
const graphOf = (files: { path: string; content: string }[]) => buildGraph(files, extractRoutes(files), extractForms(files));
const titles = (files: { path: string; content: string }[]) => graphOf(files).findings.map((f) => f.title);

describe('routes across files', () => {
  const routes = extractRoutes(fullStack);
  const find = (name: string) => routes.find((r) => `${r.method} ${r.path}` === name);
  it('joins the prefixes of nested routers and passes sign-in down', () => {
    expect(find('PATCH /api/admin/users/:id')).toMatchObject({ authHint: true });
    expect(find('POST /api/auth/login')).toMatchObject({ authHint: false });
  });
  it('reads controllers in other files', () => {
    expect(find('POST /api/orders')!.bodyFields).toEqual(['items', 'total', 'address']);
    expect(find('GET /api/orders/:id')!.impl).toMatchObject({ file: 'backend/src/controllers/orders.controller.ts', line: 6 });
  });
  it('does not take HTTP clients for servers', () => {
    expect(extractRoutes([file('src/a.ts', "import { api } from './api';\napi.get('/users');\napi.post('/users', { a: 1 });")])).toEqual([]);
  });
});

describe('cross-file findings', () => {
  const graph = graphOf(fullStack);
  const at = (title: string) => graph.findings.filter((f) => f.title.startsWith(title)).map((f) => `${f.file}:${f.line}`);
  it('finds each planted mistake in the right place, and nothing else', () => {
    expect(at('Frontend calls an endpoint that does not exist: POST /api/orders/confirm-payment')).toEqual(['frontend/src/pages/Checkout.tsx:7']);
    expect(at('Frontend sends PUT /orders/:id')).toEqual(['frontend/src/pages/Orders.tsx:7']);
    expect(at('Server trusts "total"')).toEqual(['backend/src/controllers/orders.controller.ts:12']);
    expect(at('Sign-in check missing on DELETE /api/orders/:id')).toEqual(['backend/src/routes/orders.routes.ts:9']);
    expect(at('Owner check missing on PATCH /api/orders/:id')).toEqual(['backend/src/routes/orders.routes.ts:8']);
    expect(at('No Firestore rule covers the collection "reviews"')).toEqual(['frontend/src/reviews.ts:3']);
    expect(at('Route is never called')).toEqual(['backend/src/routes/admin.routes.ts:10']);
    expect(at('Component is never used: OldBanner')).toEqual(['frontend/src/components/OldBanner.tsx:1']);
    expect(graph.findings).toHaveLength(8);
    expect(graph.findings.every((f) => f.source === 'cross-file')).toBe(true);
  });
  it('maps calls to routes, sign-in and tables', () => {
    expect(graph.links).toMatchObject({ apiCalls: 7, matched: 5 });
    expect(graph.links.items.find((l) => l.method === 'GET' && l.path === '/orders')).toMatchObject({ route: 'GET /api/orders', signIn: true, data: ['order'] });
    expect(graph.describe(new Set(['frontend/src/pages/Checkout.tsx']))).toContain('no route found');
  });
});

describe('request detection', () => {
  const calls = (code: string) => extractApiCalls([file('src/a.ts', code)]).map((c) => `${c.method} ${[...c.prefix, ...c.segments].join('/')}`);
  it('reads the usual ways to send a request', () => {
    expect(calls('fetch(`${API}/users/${id}?x=1`)')).toEqual(['GET users/:p']);
    expect(calls("fetch('/api/a', { method: 'DELETE' })")).toEqual(['DELETE api/a']);
    expect(calls("axios({ url: '/api/b', method: 'post', data: {} })")).toEqual(['POST api/b']);
    expect(calls("const { data } = useSWR('/api/c', fetcher)")).toEqual(['GET api/c']);
    expect(calls("const BASE = 'http://localhost:4000/api';\nfetch(BASE + '/d')")).toEqual(['GET api/d']);
    expect(calls("$.ajax({ type: 'PUT', url: '/api/e' })")).toEqual(['PUT api/e']);
    expect(calls("fetch('/api/f', { method })")).toEqual(['* api/f']);
  });
  it('ignores other sites, assets, comments and server code', () => {
    expect(calls("fetch('https://api.stripe.com/v1/charges')")).toEqual([]);
    expect(calls("fetch('/logo.svg')")).toEqual([]);
    expect(calls("// fetch('/api/x')")).toEqual([]);
    expect(calls("app.get('/api/x', h); router.post('/y', h); map.get('/z')")).toEqual([]);
  });
});

describe('correct projects stay quiet', () => {
  it('accepts matching calls, public lists beside protected writes, and prices worked out on the server', () => {
    expect(titles([
      file('server.js', `const express = require('express'); const app = express();
app.get('/api/products', list);
app.post('/api/products', requireAuth, requireAdmin, add);
app.post('/api/orders', requireAuth, async (req, res) => { const { items, total } = req.body; const sum = items.reduce((n, i) => n + i.price * i.qty, 0); if (sum !== total) return res.status(400).end(); res.json(await save(items, sum, req.user.id)); });
app.use('/files', proxy('http://files'));`),
      file('web/a.js', "fetch('/api/products');\nfetch('/api/products', { method: 'POST', body: JSON.stringify({ name }) });\nfetch('/api/orders', { method: 'POST', body: JSON.stringify({ items, total }) });\nfetch('/files/1');"),
    ])).toEqual([]);
  });
  it('says nothing about a frontend whose backend is not in the project', () => {
    expect(titles([file('src/a.ts', "fetch('/api/users'); fetch('/api/orders');")])).toEqual([]);
  });
  it('accepts wildcard and nested Firestore rules, and ignores the Admin SDK', () => {
    const rules = file('firestore.rules', "service cloud.firestore {\n match /databases/{db}/documents {\n  match /users/{u} { allow read: if true;\n   match /orders/{o} { allow read: if true; } }\n  match /public/{path=**} { allow read: if true; }\n }\n}");
    const web = file('src/a.ts', "import { collection, doc } from 'firebase/firestore';\ncollection(db, 'users', uid, 'orders'); doc(db, 'users', uid); collection(db, 'public');");
    expect(titles([rules, web])).toEqual([]);
    expect(titles([rules, web, file('functions/x.ts', "import { getFirestore } from 'firebase-admin/firestore';\ndb.collection('secret');")])).toEqual([]);
  });
});

it('describes the parts, the stack and the modules', () => {
  expect(detectStack(fullStack)).toMatchObject({ structure: 'Monorepo', parts: [{ path: 'backend', kind: 'Backend' }, { path: 'frontend', kind: 'Frontend' }] });
  expect(detectStack(fullStack).stack).toEqual(expect.arrayContaining(['React', 'Vite', 'Express', 'Prisma', 'Firestore']));
  const map = mapModules(fullStack, extractRoutes(fullStack));
  expect(map.of('backend/src/controllers/orders.controller.ts')).toBe('Orders');
  expect(map.of('frontend/src/pages/AdminUsers.tsx')).toBe('Admin');
  expect(map.modules.reduce((n, m) => n + m.files, 0)).toBe(fullStack.length);
  expect(map.folders.reduce((n, m) => n + m.files, 0)).toBe(fullStack.length);
});
