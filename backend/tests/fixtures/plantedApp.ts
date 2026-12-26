/** A small shop with deliberate bugs. `PLANTED` lists what a static scan must find, and where. */

// Assembled at runtime so this repository does not itself contain secret-shaped strings.
const STRIPE = ['sk', 'live', '9aK2mQ8xZ4vT7nB1cR5wY3uJ'].join('_');
const DB_URL = ['postgres://shop:', 'Xk29sLqP', '@db.internal/shop'].join('');

export const PLANTED_SECRETS = [STRIPE, 'Xk29sLqP'];

const app: Record<string, string> = {
  'server/app.js': `import express from 'express';
import cors from 'cors';
import orders from './routes/orders.js';
import { requireAuth } from './auth.js';
const app = express();
app.use(express.json());
app.use(cors({ origin: '*' }));
app.use('/api/orders', requireAuth, orders);
const stripeKey = '${STRIPE}';
const dbUrl = '${DB_URL}';
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  if (email === 'admin@shop.test' && password === 'admin123') return res.json({ ok: true });
  const user = await User.findOne({ email: req.body.email });
  console.log('login attempt', email, password);
  res.json({ token: jwt.sign({ id: user.id }, 'supersecret') });
});
app.get('/api/products', async (req, res) => {
  const rows = await db.query(\`SELECT * FROM products WHERE name LIKE '%\${req.query.q}%'\`);
  res.json(rows);
});
app.delete('/api/admin/products/:id', async (req, res) => {
  await db.query('DELETE FROM products WHERE id = $1', [req.params.id]);
  res.status(204).end();
});
app.get('/api/files', (req, res) => {
  res.sendFile(path.join(UPLOADS, req.query.name));
});
app.listen(3000);
`,
  'server/routes/orders.js': `import { Router } from 'express';
const router = Router();
router.get('/:id', async (req, res) => {
  const order = await db.order.findUnique({ where: { id: req.params.id } });
  res.json(order);
});
router.post('/', async (req, res) => {
  const { items, total, address } = req.body;
  const charge = await stripe.charges.create({ amount: total });
  try {
    await db.order.create({ data: { items, address, chargeId: charge.id } });
  } catch (err) {}
  res.json({ ok: true });
});
// TODO: add admin permission check
export default router;
`,
  'server/auth.js': `import https from 'node:https';
export const agent = new https.Agent({ rejectUnauthorized: false });
export function requireAuth(req, res, next) {
  if (!req.headers.authorization) return res.status(401).end();
  next();
}
`,
  'src/App.jsx': `import { BrowserRouter, Routes, Route } from 'react-router-dom';
export default function App() {
  return <BrowserRouter><Routes>
    <Route path="/" element={<Home />} />
    <Route path="/orders/:id" element={<RequireAuth><Order /></RequireAuth>} />
  </Routes></BrowserRouter>;
}
`,
  'src/Review.jsx': `export function Review({ review }) {
  const run = eval(review.script);
  return <div dangerouslySetInnerHTML={{ __html: review.html }} />;
}
`,
  'src/Checkout.jsx': `export const Checkout = () => (
  <form onSubmit={submit}>
    <input name="email" type="email" />
    <input name="quantity" type="number" />
    <button>Pay</button>
  </form>
);
`,
  'legacy/search.php': `<?php
$rows = mysqli_query($db, "SELECT * FROM products WHERE name = '$_GET[q]'");
echo "Results for " . $_GET['q'];
include($_GET['page']);
`,
  'jobs/report.py': `import pickle, os, sqlite3
def report(user_id, name):
    cursor.execute(f"SELECT * FROM orders WHERE user_id = {user_id}")
    os.system("zip " + name)
    try:
        return pickle.loads(open(name, "rb").read())
    except:
        pass
`,
  'db/schema.sql': `CREATE TABLE orders (id serial PRIMARY KEY, user_id int);
ALTER TABLE orders DISABLE ROW LEVEL SECURITY;
GRANT ALL ON ALL TABLES IN SCHEMA public TO anon;
UPDATE orders SET user_id = 1;
`,
  'firestore.rules': `service cloud.firestore {
  match /databases/{db}/documents {
    match /{document=**} { allow read, write: if true; }
  }
}
`,
};
export const plantedApp = Object.entries(app).map(([path, content]) => ({ path, content }));

/** [file, line, CWE] */
export const PLANTED: [string, number, string][] = [
  ['server/app.js', 7, 'CWE-942'], ['server/app.js', 9, 'CWE-798'], ['server/app.js', 10, 'CWE-798'], ['server/app.js', 11, 'CWE-307'],
  ['server/app.js', 13, 'CWE-798'], ['server/app.js', 14, 'CWE-943'], ['server/app.js', 15, 'CWE-532'], ['server/app.js', 16, 'CWE-798'],
  ['server/app.js', 19, 'CWE-89'], ['server/app.js', 22, 'CWE-862'], ['server/app.js', 27, 'CWE-22'],
  ['server/routes/orders.js', 3, 'CWE-639'], ['server/routes/orders.js', 7, 'CWE-20'], ['server/routes/orders.js', 8, 'CWE-602'],
  ['server/routes/orders.js', 12, 'CWE-390'], ['server/routes/orders.js', 15, 'CWE-1177'], ['server/auth.js', 2, 'CWE-295'],
  ['src/Review.jsx', 2, 'CWE-95'], ['src/Review.jsx', 3, 'CWE-79'],
  ['legacy/search.php', 2, 'CWE-89'], ['legacy/search.php', 3, 'CWE-79'], ['legacy/search.php', 4, 'CWE-98'],
  ['jobs/report.py', 3, 'CWE-89'], ['jobs/report.py', 4, 'CWE-78'], ['jobs/report.py', 6, 'CWE-502'], ['jobs/report.py', 7, 'CWE-390'],
  ['db/schema.sql', 2, 'CWE-284'], ['db/schema.sql', 3, 'CWE-732'], ['firestore.rules', 3, 'CWE-284'],
];
