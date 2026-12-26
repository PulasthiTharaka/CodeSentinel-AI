/** Mistakes AI coding tools often make. `STORE_BUGS` says what a static scan must report, and on which line. */
const bad: Record<string, string> = {
  'package.json': JSON.stringify({ name: 'planted-store', scripts: { dev: 'vite' }, dependencies: { express: '^4.21.0', react: '^18.3.1', 'react-router-dom': '^6.30.0', multer: '^2.0.0', firebase: '^11.0.0', stripe: '^18.0.0' } }, null, 2),
  '.gitignore': 'node_modules\ndist\n',
  'vite.config.js': `export default {
  build: { sourcemap: true },
};
`,
  'server/index.js': `import express from 'express';
import multer from 'multer';
import { exec } from 'node:child_process';
import path from 'node:path';
import magic from 'express-magic-validator-pro';
import { db, stripe } from './db.js';
const router = express.Router();
const upload = multer({ dest: 'uploads/' });
router.post('/api/orders', requireAuth, async (req, res) => {
  const { userId, productId, quantity } = req.body;
  const product = await db.product.findUnique({ where: { id: productId } });
  const total = product.price * quantity;
  await db.account.update({ where: { userId }, data: { balance: { decrement: total } } });
  await db.order.create({ data: { userId, total } });
  res.status(201).json({ total });
});
router.get('/api/discount', requireAuth, (req, res) => {
  res.json(applyDiscount(req.query.discount));
});
router.post('/api/preview', requireAuth, async (req, res) => {
  const { url } = req.body;
  const page = await fetch(url);
  res.send(await page.text());
});
router.get('/api/files/:file', requireAuth, (req, res) => {
  const name = req.params.file;
  const target = path.join(BASE, name);
  res.sendFile(target);
});
router.post('/api/convert', requireAuth, (req, res) => {
  const { format } = req.body;
  exec('convert in.png out.' + format);
  res.end();
});
router.get('/api/reviews', (req, res) => {
  res.json([{ id: 1, text: 'Great' }, { id: 2, text: 'Good' }]);
});
router.post('/api/photos', requireAuth, upload.single('photo'), (req, res) => res.json({ ok: Boolean(req.file) }));
export async function sendReminders(users) {
  for (const user of users) {
    await db.reminder.create({ data: { userId: user.id } });
  }
}
export function exportReport() {
  throw new Error('Not implemented');
}
// TODO: implement the refund flow
`,
  'src/App.jsx': `import { Route, Routes } from 'react-router-dom';
export const App = () => <Routes>
  <Route path="/" element={<Home />} />
  <Route path="/login" element={<Login />} />
  <Route path="/orders" element={<RequireAuth><Orders /></RequireAuth>} />
</Routes>;
`,
  'src/Orders.jsx': `import { useEffect, useState } from 'react';
import { collection, getDocs } from 'firebase/firestore';
export function Orders({ db }) {
  const [orders, setOrders] = useState([]);
  const [count, setCount] = useState(0);
  useEffect(() => {
    getDocs(collection(db, 'orders')).then((s) => setOrders(s.docs));
  });
  useEffect(() => {
    setCount(count + 1);
  }, [count]);
  const refresh = async () => {
    const res = await fetch('http://localhost:3000/api/orders');
    setOrders(await res.json());
  };
  const save = (user) => {
    localStorage.setItem('authToken', user.token);
    sessionStorage.setItem('profile', JSON.stringify({ email: user.email }));
  };
  return (
    <div>
      <img src="/logo.png" />
      <div onClick={refresh}>Refresh</div>
      <button onClick={save}><SaveIcon /></button>
      <ul>{orders.map((o) => <li>{o.id}</li>)}</ul>
      <ul>{orders.map((o, i) => <li key={i}>{o.id}</li>)}</ul>
      <div className="w-[1200px]">Wide</div>
      <p className="bg-white text-gray-300">Pale</p>
    </div>
  );
}
`,
  'src/Login.jsx': `export const Login = () => (
  <form onSubmit={submit}>
    <input name="email" type="email" placeholder="Email" />
    <input name="password" type="password" placeholder="Password" />
    <button type="submit">Sign in</button>
  </form>
);
`,
  'firestore.rules': `service cloud.firestore {
  match /databases/{db}/documents {
    match /orders/{id} {
      allow create: if request.auth.uid == request.resource.data.userId;
    }
  }
}
`,
};
export const plantedStore = Object.entries(bad).map(([path, content]) => ({ path, content }));

/** [file, text on the reported line, part of the title] */
export const STORE_BUGS: [string, string, string][] = [
  ['server/index.js', "'/api/orders'", 'Submitting twice'],
  ['server/index.js', "'/api/orders'", 'Errors are not handled'],
  ['server/index.js', 'const { userId, productId', 'User ID taken from the request'],
  ['server/index.js', 'product.price * quantity', 'Zero or negative amounts'],
  ['server/index.js', 'db.account.update', 'Related writes are not in one transaction'],
  ['server/index.js', 'req.query.discount', 'Price or total trusted'],
  ['server/index.js', 'await fetch(url)', 'Server requests a URL'],
  ['server/index.js', 'path.join(BASE', 'File path taken from the request'],
  ['server/index.js', "exec('convert", 'Request data runs as a shell command'],
  ['server/index.js', "text: 'Great'", 'Made-up response'],
  ['server/index.js', 'multer({', 'Uploaded files are not checked'],
  ['server/index.js', 'multer({', 'Uploads have no size limit'],
  ['server/index.js', 'for (const user', 'Query inside a loop'],
  ['server/index.js', "'Not implemented'", 'not implemented'],
  ['server/index.js', '// TODO: implement', 'Unfinished code marked TODO'],
  ['server/index.js', 'express-magic-validator-pro', 'imported but not in package.json'],
  ['src/Orders.jsx', 'useEffect(() => {', 'Effect updates state on every render'],
  ['src/Orders.jsx', "getDocs(collection(db, 'orders'))", 'All rows loaded without a limit'],
  ['src/Orders.jsx', "getDocs(collection(db, 'orders'))", 'Promise failure is not handled'],
  ['src/Orders.jsx', 'setCount(count + 1)', 'Effect changes "count"'],
  ['src/Orders.jsx', 'const refresh', 'Failed request is not handled'],
  ['src/Orders.jsx', 'http://localhost:3000', 'Local or test address'],
  ['src/Orders.jsx', "'authToken'", 'Sign-in token kept in browser storage'],
  ['src/Orders.jsx', 'sessionStorage', 'Personal data kept in browser storage'],
  ['src/Orders.jsx', '(o) => <li>', 'List items have no key'],
  ['src/Orders.jsx', 'key={i}', 'List position used as key'],
  ['firestore.rules', 'allow create', 'Rules do not check the fields'],
];
/** [file, text on the reported line, rule] */
export const STORE_A11Y: [string, string, string][] = [
  ['src/Orders.jsx', '<img', 'Image has no alt text'], ['src/Orders.jsx', '<div onClick', 'Clickable element'], ['src/Orders.jsx', '<SaveIcon', 'Icon button has no name'],
  ['src/Orders.jsx', 'w-[1200px]', 'Fixed width'], ['src/Orders.jsx', 'text-gray-300', 'Text contrast'], ['src/Login.jsx', 'name="email"', 'Field has no label'], ['src/Login.jsx', 'name="password"', 'Field has no label'],
];

/** The same features done properly. */
const good: Record<string, string> = {
  'package.json': JSON.stringify({ name: 'safe-store', scripts: { test: 'vitest run' }, dependencies: { express: '^4.21.0', react: '^18.3.1', multer: '^2.0.0', firebase: '^11.0.0', zod: '^4.0.0' }, devDependencies: { '@types/geojson': '^1.0.0', vitest: '^3.0.0' } }),
  '.gitignore': 'node_modules\n.env\n',
  'tsconfig.json': '{ "compilerOptions": { "strict": true, "paths": { "@app/*": ["./src/*"], "utils": ["./src/utils"] } } }',
  'server/index.js': `import express from 'express';
import multer from 'multer';
import path from 'node:path';
import fs from 'fs/promises';
import { x } from '@app/x';
import u from 'utils';
import '@/styles.css';
import type { Point } from 'geojson';
const upload = multer({ dest: 'uploads/', limits: { fileSize: 1e6 }, fileFilter });
router.post('/api/orders', requireAuth, async (req, res, next) => {
  try {
    const { items, quantity } = req.body;
    if (!Number.isInteger(quantity) || quantity < 1) return res.status(400).end();
    const key = req.get('Idempotency-Key');
    const seen = await db.order.findUnique({ where: { idempotencyKey: key } });
    const total = price * quantity;
    await db.$transaction(async (tx) => {
      await tx.account.update({ where: { userId: req.user.id }, data: { balance: { decrement: total } } });
      await tx.order.create({ data: { userId: req.user.id, total } });
    });
    res.status(201).json({ total });
  } catch (err) { next(err); }
});
router.post('/api/preview', requireAuth, async (req, res, next) => {
  try {
    const target = new URL(String(req.body.url));
    if (!ALLOWED_HOSTS.has(target.hostname)) return res.status(400).end();
    res.send(await (await fetch(target)).text());
  } catch (err) { next(err); }
});
router.get('/api/files/:file', requireAuth, (req, res) => {
  const full = path.resolve(BASE, req.params.file);
  if (!full.startsWith(BASE + path.sep)) return res.status(400).end();
  res.sendFile(full);
});
const API = process.env.API_URL || 'http://localhost:3000';
export async function sendReminders(users) {
  await db.reminder.createMany({ data: users.map((u) => ({ userId: u.id })) });
}
async function upsert(id, data) {
  if (id) { await db.order.update({ where: { id }, data }); return; }
  await db.order.create({ data });
}
let page = 1;
while (hasMore) { await fetch(url + page++); }
`,
  'src/Orders.jsx': `import { useEffect, useState } from 'react';
import { collection, getDocs, limit, query } from 'firebase/firestore';
export function Orders({ db, filter }) {
  const [orders, setOrders] = useState([]);
  const [page, setPage] = useState(0);
  useEffect(() => {
    getDocs(query(collection(db, 'orders'), limit(50))).then((s) => setOrders(s.docs)).catch(report);
  }, [db]);
  useEffect(() => { setPage(0); }, [filter, page]);
  useEffect(() => { if (page > 9) { setPage(page - 1); } }, [page]);
  const refresh = async () => {
    try { setOrders(await (await fetch('/api/orders')).json()); } catch { setOrders([]); }
  };
  const load = async () => { const r = await fetch('/api'); return r.json(); };
  const sample = "import fake from 'not-a-real-package-at-all'";
  const text = <p>Don't worry, it's fine</p>;
  return (
    <div className="w-full max-w-[1200px]">
      <img src="/logo.png" alt="" />
      <button onClick={refresh} aria-label="Refresh"><RefreshIcon /></button>
      <button onClick={load}>{busy ? <Spin /> : 'Load'}</button>
      <div role="button" tabIndex={0} onClick={refresh} onKeyDown={onKey}>Refresh</div>
      <label>City <input name="city" /></label>
      <label htmlFor="email">Email</label><input id="email" name="email" />
      <input type="hidden" name="csrf" />
      <ul>{orders.map((o, i) => <li key={o.id} data-n={i}>{o.id}</li>)}</ul>
      <ul>{orders.map((o) => { return <Row key={o.id} {...o} />; })}</ul>
      <ul>{TABS.map((t, i) => <li key={i}>{t}</li>)}</ul>
      <div className="lg:w-[1200px] text-gray-300 bg-black">Wide</div>
      <div className="overflow-x-auto"><table className="min-w-[720px]" /></div>
    </div>
  );
}
`,
  'src/Orders.test.jsx': "import { it } from 'vitest';\nimport { Orders } from './Orders';\nit('works', () => Orders);\n",
  'firestore.rules': `service cloud.firestore {
  match /databases/{db}/documents {
    function valid() { let d = request.resource.data; return d.keys().hasOnly(['userId']) && d.userId is string; }
    match /orders/{id} { allow create: if request.auth.uid == request.resource.data.userId && valid(); allow delete: if request.auth.uid == resource.data.userId; }
  }
}
`,
};
export const safeStore = Object.entries(good).map(([path, content]) => ({ path, content }));
