/** A small shop split into frontend, backend and rules, with mistakes that only show when the parts are read together. */
const files: Record<string, string> = {
  'package.json': JSON.stringify({ name: 'shop', private: true, workspaces: ['frontend', 'backend'] }),
  'frontend/package.json': JSON.stringify({ name: 'web', dependencies: { react: '18.3.1', 'react-router-dom': '6.30.0', axios: '1.8.0', firebase: '11.0.0' }, devDependencies: { vite: '6.0.0', typescript: '5.8.0' } }),
  'backend/package.json': JSON.stringify({ name: 'api', dependencies: { express: '4.21.0', '@prisma/client': '6.0.0' }, scripts: { test: 'vitest' } }),
  'frontend/src/App.tsx': `import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { Checkout } from './pages/Checkout';
import { Login } from './pages/Login';
import { Orders } from './pages/Orders';
import { AdminUsers } from './pages/AdminUsers';
export default function App() {
  return (<BrowserRouter><Routes>
    <Route path="/login" element={<Login />} />
    <Route path="/checkout" element={<Checkout />} />
    <Route path="/orders" element={<Orders />} />
    <Route path="/admin/users" element={<AdminUsers />} />
  </Routes></BrowserRouter>);
}
`,
  'frontend/src/api/client.ts': `import axios from 'axios';
export const http = axios.create({ baseURL: import.meta.env.VITE_API_URL ?? '/api' });
`,
  'frontend/src/pages/Login.tsx': `import { useState } from 'react';
import { http } from '../api/client';
export function Login() {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const submit = async () => { await http.post('/auth/login', { email, password }); };
  return (<form onSubmit={submit}>
    <label>Email <input name="email" value={email} onChange={(e) => setEmail(e.target.value)} /></label>
    <label>Password <input name="password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} /></label>
    <button type="submit">Sign in</button>
  </form>);
}
`,
  'frontend/src/pages/Checkout.tsx': `import { useState } from 'react';
import { http } from '../api/client';
export function Checkout({ cart }: { cart: { items: { id: string; qty: number }[]; total: number } }) {
  const [address, setAddress] = useState('');
  const pay = async () => {
    await http.post('/orders', { items: cart.items, total: cart.total, address });
    await http.post('/orders/confirm-payment', { address });
  };
  return (<form onSubmit={pay}>
    <label>Address <input name="address" value={address} onChange={(e) => setAddress(e.target.value)} /></label>
    <button type="submit">Pay</button>
  </form>);
}
`,
  'frontend/src/pages/Orders.tsx': `import { useEffect, useState } from 'react';
import { http } from '../api/client';
import { watchReviews } from '../reviews';
export function Orders() {
  const [orders, setOrders] = useState<{ id: string }[]>([]);
  useEffect(() => { http.get('/orders').then((r) => setOrders(r.data)).catch(() => setOrders([])); watchReviews('me'); }, []);
  const cancel = async (id: string) => { await http.put(\`/orders/\${id}\`, { status: 'cancelled' }); };
  return <ul>{orders.map((o) => <li key={o.id}><button type="button" onClick={() => cancel(o.id)}>Cancel</button></li>)}</ul>;
}
`,
  'frontend/src/pages/AdminUsers.tsx': `export function AdminUsers() {
  const promote = async (id: string) => {
    await fetch(\`/api/admin/users/\${id}\`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ role: 'admin' }) });
  };
  const load = () => fetch('http://localhost:4000/api/admin/users');
  return <button type="button" onClick={() => { void load(); void promote('1'); }}>Promote</button>;
}
`,
  'frontend/src/components/OldBanner.tsx': `export function OldBanner() { return <p>Spring sale</p>; }
`,
  'frontend/src/reviews.ts': `import { collection, getFirestore, query, where, onSnapshot, doc, setDoc } from 'firebase/firestore';
const db = getFirestore();
export const watchReviews = (uid: string) => onSnapshot(query(collection(db, 'reviews'), where('userId', '==', uid)), () => undefined);
export const saveProfile = (uid: string, name: string) => setDoc(doc(db, 'profiles', uid), { name });
`,
  'backend/src/server.ts': `import express from 'express';
import { api } from './routes/index.js';
const app = express();
app.use(express.json());
app.use('/api', api);
app.listen(4000);
`,
  'backend/src/routes/index.ts': `import { Router } from 'express';
import { authRoutes } from './auth.routes.js';
import { orderRoutes } from './orders.routes.js';
import { adminRoutes } from './admin.routes.js';
import { requireAuth, requireAdmin } from '../middleware/auth.js';
export const api = Router();
api.use('/auth', authRoutes);
api.use('/orders', orderRoutes);
api.use('/admin', requireAuth, requireAdmin, adminRoutes);
`,
  'backend/src/middleware/auth.ts': `import type { NextFunction, Request, Response } from 'express';
export function requireAuth(req: Request, res: Response, next: NextFunction) { if (!req.user) { res.status(401).end(); return; } next(); }
export function requireAdmin(req: Request, res: Response, next: NextFunction) { if (req.user.role !== 'admin') { res.status(403).end(); return; } next(); }
`,
  'backend/src/routes/auth.routes.ts': `import { Router } from 'express';
import { login } from '../controllers/auth.controller.js';
export const authRoutes = Router();
authRoutes.post('/login', login);
`,
  'backend/src/controllers/auth.controller.ts': `import type { Request, Response } from 'express';
import { signIn } from '../services/accounts.js';
export async function login(req: Request, res: Response) {
  const { email, password } = req.body;
  if (!email || !password) { res.status(400).end(); return; }
  res.json(await signIn(email, password));
}
`,
  'backend/src/services/accounts.ts': `export async function signIn(email: string, password: string) { return { email, ok: password.length > 0 }; }
`,
  'backend/src/routes/orders.routes.ts': `import { Router } from 'express';
import { requireAuth } from '../middleware/auth.js';
import * as orders from '../controllers/orders.controller.js';
export const orderRoutes = Router();
orderRoutes.get('/', requireAuth, orders.list);
orderRoutes.get('/:id', requireAuth, orders.getOne);
orderRoutes.post('/', requireAuth, orders.create);
orderRoutes.patch('/:id', requireAuth, orders.update);
orderRoutes.delete('/:id', orders.remove);
`,
  'backend/src/controllers/orders.controller.ts': `import type { Request, Response } from 'express';
import { prisma } from '../db.js';
export const list = async (req: Request, res: Response) => {
  res.json(await prisma.order.findMany({ where: { userId: req.user.id }, take: 50 }));
};
export const getOne = async (req: Request, res: Response) => {
  const order = await prisma.order.findFirst({ where: { id: req.params.id, userId: req.user.id } });
  if (!order) { res.status(404).end(); return; }
  res.json(order);
};
export const create = async (req: Request, res: Response) => {
  const { items, total, address } = req.body;
  const order = await prisma.order.create({ data: { items, total, address, userId: req.user.id } });
  res.status(201).json(order);
};
export const update = async (req: Request, res: Response) => {
  const { address } = req.body;
  res.json(await prisma.order.update({ where: { id: req.params.id }, data: { address } }));
};
export const remove = async (req: Request, res: Response) => {
  await prisma.order.delete({ where: { id: req.params.id } });
  res.status(204).end();
};
`,
  'backend/src/routes/admin.routes.ts': `import { Router } from 'express';
import { prisma } from '../db.js';
export const adminRoutes = Router();
adminRoutes.get('/users', async (_req, res) => { res.json(await prisma.user.findMany({ take: 50 })); });
adminRoutes.patch('/users/:id', async (req, res) => {
  const { role } = req.body;
  if (!['user', 'admin'].includes(role)) { res.status(400).end(); return; }
  res.json(await prisma.user.update({ where: { id: req.params.id }, data: { role } }));
});
adminRoutes.get('/audit-log', async (_req, res) => { res.json(await prisma.audit.findMany({ take: 50 })); });
`,
  'backend/src/db.ts': `import { PrismaClient } from '@prisma/client';
export const prisma = new PrismaClient();
`,
  'firestore.rules': `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /profiles/{userId} {
      allow read, write: if request.auth != null && request.auth.uid == userId;
    }
    match /review/{id} {
      allow read: if request.auth != null && resource.data.userId == request.auth.uid;
    }
  }
}
`,
  'README.md': '# Shop\n',
};

export const fullStack = Object.entries(files).map(([path, content]) => ({ path, content }));
