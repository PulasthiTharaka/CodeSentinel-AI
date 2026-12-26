import { toFullScan } from '../services/scoring';
import type { A11yReport, ApiLink, ProjectReport, Endpoint, EngineStatus, Finding, FormInfo, FullScan, HygieneReport, LoadRunResult, QualityIssue, UatCase } from '../types';

/** Realistic sample results for a fictional AI-generated shop. No real project was scanned. */

type F = Omit<Finding, 'id' | 'cwe' | 'fix'> & { cwe?: string; fix?: [startLine: number, before: string, after: string] };

const RAW: F[] = [
  { title: 'Order total is trusted from the browser', severity: 'Critical', category: 'Logic/Edge Cases', cwe: 'CWE-602', file: 'server/routes/checkout.ts', line: 24, confidence: 96, source: 'ai',
    explanation: 'The checkout handler charges the amount sent in the request body. A buyer can edit the request and pay any price for any cart.',
    recommendation: 'Load prices from the database by product ID and compute the total on the server.',
    fix: [22, `const { items, total, currency } = req.body;

const intent = await stripe.paymentIntents.create({
  amount: Math.round(total * 100),
  currency,
});`, `const { items } = CheckoutSchema.parse(req.body);
const products = await getProductsByIds(items.map((i) => i.productId));
const total = calculateTotalCents(items, products);

const intent = await stripe.paymentIntents.create({
  amount: total,
  currency: 'usd',
});`] },
  { title: 'Any user can read and change any order', severity: 'Critical', category: 'Security', cwe: 'CWE-639', file: 'server/routes/orders.ts', line: 41, confidence: 94, source: 'ai',
    explanation: 'The handler looks up an order by the ID in the URL and never checks who owns it. IDs are sequential, so an attacker can walk through every order, including names and addresses.',
    recommendation: 'Filter by the signed-in user in the same query, and return 404 when nothing matches.',
    fix: [40, `router.get('/:id', async (req, res) => {
  const order = await db.order.findUnique({
    where: { id: Number(req.params.id) },
  });
  res.json(order);
});`, `router.get('/:id', requireAuth, async (req, res) => {
  const order = await db.order.findFirst({
    where: { id: Number(req.params.id), userId: req.user.id },
  });
  if (!order) return res.status(404).json({ error: 'Order not found' });
  res.json(order);
});`] },
  { title: 'Firestore rules allow public access', severity: 'Critical', category: 'Security', cwe: 'CWE-284', file: 'firestore.rules', line: 5, confidence: 99, source: 'patterns',
    explanation: 'This rule grants read and write access to anyone on the internet, signed in or not.',
    recommendation: 'Require sign-in and compare request.auth.uid with the owner stored on each document.',
    fix: [4, `match /{document=**} {
  allow read, write: if true;
}`, `match /profiles/{userId} {
  allow read, write: if request.auth != null
    && request.auth.uid == userId;
}`] },
  { title: 'Package "react-stripe-easy-checkout" is not on the npm registry', severity: 'Critical', category: 'AI-Generated Smells', cwe: 'CWE-1357', file: 'package.json', line: 31, confidence: 92, source: 'registry-check',
    explanation: 'AI assistants sometimes invent package names. Anyone can register this name and have their code run on your next install.',
    recommendation: 'Replace it with the official @stripe/react-stripe-js package.' },
  { title: 'Search query is open to SQL injection', severity: 'High', category: 'Security', cwe: 'CWE-89', file: 'server/routes/products.ts', line: 18, confidence: 95, source: 'ai',
    explanation: 'The search term is placed directly into a raw SQL string, so a crafted search can read other tables, including password hashes.',
    recommendation: 'Use a parameterized query.',
    fix: [17, "const rows = await db.$queryRawUnsafe(\n  `SELECT * FROM products WHERE name LIKE '%${req.query.q}%'`,\n);", "const term = `%${String(req.query.q ?? '').slice(0, 100)}%`;\nconst rows = await db.$queryRaw`\n  SELECT id, name, price FROM products\n  WHERE name LIKE ${term} LIMIT 50`;"] },
  { title: 'Hardcoded fallback for the JWT secret', severity: 'High', category: 'AI-Generated Smells', cwe: 'CWE-1188', file: 'server/lib/auth.ts', line: 6, confidence: 93, source: 'patterns',
    explanation: 'When JWT_SECRET is missing, the server signs sessions with a value visible in source. Anyone who has read the code can forge an admin session.',
    recommendation: 'Stop at startup when the variable is missing.',
    fix: [6, "const JWT_SECRET = process.env.JWT_SECRET || 'super-secret-key';", "const JWT_SECRET = process.env.JWT_SECRET;\nif (!JWT_SECRET) {\n  throw new Error('JWT_SECRET is required');\n}"] },
  { title: 'Admin check happens only in the browser', severity: 'High', category: 'Security', cwe: 'CWE-862', file: 'server/routes/admin.ts', line: 9, confidence: 90, source: 'ai',
    explanation: 'The admin page hides itself from regular users, but the API behind it accepts requests from any signed-in account.',
    recommendation: 'Check the role on the server for every admin route.',
    fix: [9, "router.use(requireAuth);", "router.use(requireAuth, requireRole('admin'));"] },
  { title: 'Stock can go negative when two people buy at once', severity: 'High', category: 'Logic/Edge Cases', cwe: 'CWE-362', file: 'server/services/inventory.ts', line: 33, confidence: 87, source: 'ai',
    explanation: 'Stock is read, checked, then written in separate steps. Two simultaneous purchases both pass the check and oversell the last item.',
    recommendation: 'Make the check and the decrement one conditional update.',
    fix: [32, `const item = await db.product.findUnique({ where: { id } });
if (item.stock < qty) throw new Error('Out of stock');
await db.product.update({
  where: { id },
  data: { stock: item.stock - qty },
});`, `const { count } = await db.product.updateMany({
  where: { id, stock: { gte: qty } },
  data: { stock: { decrement: qty } },
});
if (count === 0) throw new OutOfStockError(id);`] },
  { title: 'Customer text can steer the support chatbot', severity: 'High', category: 'Security', cwe: 'CWE-1427', file: 'server/routes/support.ts', line: 27, confidence: 82, source: 'ai',
    explanation: 'Messages are joined into the system prompt, and the reply can trigger refunds. A customer can write instructions that make the assistant issue one.',
    recommendation: 'Keep customer text in the user role and require server-side checks before any refund.',
    fix: [26, "const system = `You are a support agent. ${message}`;\nconst reply = await llm.chat({ system });", "const reply = await llm.chat({\n  system: SUPPORT_PROMPT,\n  messages: [{ role: 'user', content: message }],\n});"] },
  { title: 'axios: request forgery and credential leakage', severity: 'High', category: 'Dependencies', cwe: 'CWE-918', file: 'package.json', line: 18, confidence: 95, source: 'npm-audit',
    explanation: 'The installed range of axios includes versions with known advisories.', recommendation: 'Upgrade axios to the latest 1.x release.' },
  { title: 'Product reviews are rendered as raw HTML', severity: 'Medium', category: 'Security', cwe: 'CWE-79', file: 'src/components/ReviewList.tsx', line: 22, confidence: 88, source: 'ai',
    explanation: 'Review text is inserted as HTML, so a review containing a script runs in every visitor\'s browser.',
    recommendation: 'Render the text directly.',
    fix: [22, '<p dangerouslySetInnerHTML={{ __html: review.body }} />', '<p className="whitespace-pre-line">{review.body}</p>'] },
  { title: 'Cart crashes when a product was deleted', severity: 'Medium', category: 'Logic/Edge Cases', cwe: 'CWE-476', file: 'src/pages/Cart.tsx', line: 47, confidence: 84, source: 'ai',
    explanation: 'The page assumes every cart line still has a product. When one was removed from the shop, the whole page fails to load.',
    recommendation: 'Skip missing products and tell the shopper.',
    fix: [47, 'const price = products.find((p) => p.id === line.productId).price;', 'const product = products.find((p) => p.id === line.productId);\nif (!product) return <UnavailableLine key={line.id} line={line} />;\nconst { price } = product;'] },
  { title: 'Order list loads customers one at a time', severity: 'Medium', category: 'Performance', cwe: 'CWE-1050', file: 'server/routes/admin.ts', line: 38, confidence: 80, source: 'patterns',
    explanation: 'One database query runs per order. With 500 orders the page makes 501 queries.',
    recommendation: 'Load the related customers in the same query.',
    fix: [36, `const orders = await db.order.findMany();
for (const order of orders) {
  order.user = await db.user.findUnique({ where: { id: order.userId } });
}`, `const orders = await db.order.findMany({
  include: { user: { select: { id: true, name: true } } },
  take: 50,
});`] },
  { title: 'Email validation is a stub', severity: 'Medium', category: 'AI-Generated Smells', cwe: 'CWE-20', file: 'src/lib/validate.ts', line: 3, confidence: 91, source: 'ai',
    explanation: 'The function always returns true and carries a comment saying real validation comes later.',
    recommendation: 'Implement the check with the schema library the project already uses.',
    fix: [3, "export function isValidEmail(email: string) {\n  // TODO: implement real validation\n  return true;\n}", "export function isValidEmail(email: string) {\n  return z.email().safeParse(email).success;\n}"] },
  { title: 'API accepts calls from every website', severity: 'Medium', category: 'Security', cwe: 'CWE-942', file: 'server/index.ts', line: 14, confidence: 76, source: 'patterns',
    explanation: 'Cross-origin access is open to all origins.', recommendation: 'List the shop\'s own domains.',
    fix: [14, 'app.use(cors());', "app.use(cors({ origin: ['https://shop.example.com'] }));"] },
  { title: 'Payment errors are swallowed', severity: 'Low', category: 'AI-Generated Smells', cwe: 'CWE-390', file: 'src/pages/Checkout.tsx', line: 88, confidence: 86, source: 'patterns',
    explanation: 'An empty catch block hides failed payments, so the shopper sees nothing happen.', recommendation: 'Show the error and keep the form filled in.',
    fix: [85, `try {
  await confirmPayment();
} catch (e) {}`, `try {
  await confirmPayment();
} catch (error) {
  setMessage(toPaymentMessage(error));
}`] },
  { title: 'Product images have no size limit', severity: 'Low', category: 'Performance', cwe: 'CWE-770', file: 'server/routes/upload.ts', line: 12, confidence: 72, source: 'ai',
    explanation: 'Uploads are read fully into memory with no limit, so one large file can exhaust the server.', recommendation: 'Set a file size limit.',
    fix: [12, 'const upload = multer({ storage: multer.memoryStorage() });', 'const upload = multer({\n  storage: multer.memoryStorage(),\n  limits: { fileSize: 5 * 1024 * 1024, files: 1 },\n});'] },
  { title: 'Shell command built from variables', severity: 'High', category: 'Security', cwe: 'CWE-78', file: 'scripts/backup.js', line: 11, confidence: 70, source: 'patterns', likelyFalsePositive: true,
    reviewNote: 'The interpolated value is a constant defined two lines above and never comes from user input.',
    explanation: 'The command runs through a shell with an interpolated value.', recommendation: 'Use execFile with an argument array.' },
];

const findings: Finding[] = RAW.map(({ fix, cwe, ...f }, i) => ({
  ...f, id: `F_${String(i + 1).padStart(3, '0')}`, cwe: cwe ?? null, fix: fix ? { startLine: fix[0], before: fix[1], after: fix[2] } : null,
}));

const endpoints: Endpoint[] = ([
  ['GET', '/api/products', 'products.ts', 12, false], ['GET', '/api/products/:id', 'products.ts', 29, false], ['POST', '/api/auth/login', 'auth.ts', 15, false],
  ['POST', '/api/auth/register', 'auth.ts', 38, false], ['GET', '/api/orders', 'orders.ts', 22, true], ['GET', '/api/orders/:id', 'orders.ts', 40, false],
  ['POST', '/api/checkout', 'checkout.ts', 20, true], ['POST', '/api/products/:id/reviews', 'products.ts', 51, true], ['GET', '/api/admin/orders', 'admin.ts', 34, true],
  ['DELETE', '/api/admin/products/:id', 'admin.ts', 60, true],
] as const).map(([method, path, file, line, authHint]) => ({ method, path, file: `server/routes/${file}`, line, authHint }));
const FIELDS: Record<string, string[]> = { '/api/auth/login': ['email', 'password'], '/api/auth/register': ['name', 'email', 'password'], '/api/checkout': ['items', 'total', 'currency'], '/api/products/:id/reviews': ['rating', 'text'] };
for (const e of endpoints) if (e.method === 'POST' && FIELDS[e.path]) e.bodyFields = FIELDS[e.path];
endpoints.push(...([['/', 'Home', false], ['/login', 'Login', false], ['/checkout', 'Checkout', true], ['/orders/:id', 'Order', true]] as const)
  .map(([path, component, authHint], i) => ({ method: 'PAGE', path, file: 'src/App.tsx', line: 14 + i, authHint, components: [component] })));

const issue = (severity: QualityIssue['severity'], rule: string, file: string, line: number, detail: string, recommendation: string, reference: string): QualityIssue => ({ severity, rule, file, line, detail, recommendation, reference });
const accessibility: A11yReport = { filesChecked: 34, elementsChecked: 612, totalIssues: 5, issues: [
  issue('High', 'Image has no alt text', 'src/components/ProductCard.tsx', 18, '<img> has no alt attribute.', 'Describe the image in alt, or use alt="" when it is only decoration.', 'WCAG 1.1.1'),
  issue('High', 'Field has no label', 'src/pages/Checkout.tsx', 61, '<input name="postcode"> has no label, only a placeholder that disappears while typing.', 'Add a <label> linked with htmlFor and id, or an aria-label.', 'WCAG 1.3.1, 4.1.2'),
  issue('High', 'Clickable element does not work with a keyboard', 'src/components/CartDrawer.tsx', 27, '<div> reacts to clicks but has no keyboard handler or role.', 'Use a <button>.', 'WCAG 2.1.1'),
  issue('Medium', 'Fixed width can overflow small screens', 'src/pages/Admin.tsx', 40, '<div> is 1200 pixels wide at every screen size.', 'Use w-full with a max-width, or add the fixed width only at a larger breakpoint.', 'WCAG 1.4.10'),
  issue('Medium', 'Text contrast is too low', 'src/components/Footer.tsx', 9, 'text-gray-300 on bg-white.', 'Use a darker text color.', 'WCAG 1.4.3'),
] };
const hygiene: HygieneReport = {
  metrics: { codeFiles: 61, codeLines: 8_140, longestFile: 'src/pages/Admin.tsx', longestFileLines: 742, oversizedFiles: 1, deeplyNestedFiles: 1, duplicateBlocks: 2, unusedExports: 1, consoleLogs: 14, testFiles: 3, testCommand: true },
  totalIssues: 5, issues: [
    issue('High', '.gitignore does not list .env', '.gitignore', 1, 'A file with real passwords and keys could be committed by accident.', 'Add a line with .env.', 'Configuration'),
    issue('Medium', 'Source maps are published', 'vite.config.ts', 8, 'Visitors can read the original source code of the site in their browser.', 'Turn source maps off for production.', 'Configuration'),
    issue('Low', 'File is very long', 'src/pages/Admin.tsx', 1, '742 lines. The guide value is 500.', 'Split it by responsibility.', 'Maintainability'),
    issue('Low', 'Copied code', 'server/routes/admin.ts', 72, 'At least 8 lines match server/routes/orders.ts:22.', 'Move the shared part into one function.', 'Maintainability'),
    issue('Low', 'Unused export', 'src/lib/format.ts', 31, 'No other file mentions formatWeight.', 'Delete it if nothing outside this project uses it.', 'Maintainability'),
  ],
};

const forms: FormInfo[] = [
  { file: 'src/pages/Login.tsx', fields: ['email', 'password'] },
  { file: 'src/pages/Checkout.tsx', fields: ['fullName', 'address', 'city', 'postcode'] },
];

type U = [module: string, type: UatCase['type'], priority: UatCase['priority'], scenario: string, preconditions: string, steps: string[], expected: string, status?: UatCase['status']];
const UAT: U[] = [
  ['Checkout', 'Happy Path', 'High', 'Buy two items with a valid card', 'Signed in. Cart holds 2 items in stock.', ['Open the cart and choose Checkout', 'Enter a valid address', 'Pay with a test card'], 'A confirmation page shows the order number, and the total matches the cart.', 'Pass'],
  ['Checkout', 'Negative', 'High', 'Changed total is refused', 'Browser developer tools are open.', ['Start a checkout for a $80 cart', 'Edit the request so the total is $1', 'Send it'], 'The charge is $80, or the request is refused.', 'Fail'],
  ['Checkout', 'Error Handling', 'High', 'Declined card', 'Cart holds 1 item.', ['Pay with a test card that is always declined'], 'A clear message appears, the form stays filled in, and no order is created.'],
  ['Checkout', 'Boundary/Edge', 'High', 'Two shoppers buy the last item', 'One product has stock of 1. Two accounts are signed in.', ['Add the product to both carts', 'Pay in both browsers at the same moment'], 'One order succeeds. The other shopper is told the item is out of stock.', 'Fail'],
  ['Orders', 'Happy Path', 'Medium', 'View past orders', 'Account has 3 orders.', ['Open My orders'], 'All 3 orders appear, newest first.', 'Pass'],
  ['Orders', 'Role/Auth', 'High', 'Open another customer\'s order', 'Order 1042 belongs to account B.', ['Sign in as account A', 'Go to /orders/1042'], 'A "not found" page appears, with no order data.', 'Fail'],
  ['Accounts', 'Happy Path', 'High', 'Register and sign in', 'Email address is not in use.', ['Register with a new email', 'Sign out', 'Sign in again'], 'Both steps succeed and the account name is shown.', 'Pass'],
  ['Accounts', 'Negative', 'High', 'Register with an invalid email', 'Signed out.', ['Enter "not-an-email" and submit'], 'A message by the field explains the problem and no account is created.'],
  ['Accounts', 'Negative', 'Medium', 'Repeated wrong passwords', 'Account exists.', ['Enter a wrong password 10 times in one minute'], 'Further attempts are slowed or blocked, without revealing whether the email exists.'],
  ['Catalog', 'Boundary/Edge', 'Medium', 'Search with special characters', 'Catalog has products.', ["Search for: O'Brien %", 'Search for a 5,000-character string'], 'Results or an empty state appear, with no server error.'],
  ['Reviews', 'Negative', 'High', 'Review containing HTML', 'Signed in and has bought the product.', ['Submit a review with the text <b>bold</b>'], 'The tags are shown as plain text.'],
  ['Cart', 'Error Handling', 'Medium', 'Product removed while in the cart', 'Product is in the cart, then deleted by an admin.', ['Reload the cart'], 'The cart loads and marks the item as unavailable.'],
  ['Admin', 'Role/Auth', 'High', 'Regular user calls the admin API', 'Signed in as a regular customer.', ['Request /api/admin/orders directly'], 'Access is denied.'],
  ['Admin', 'Happy Path', 'Medium', 'Admin removes a product', 'Signed in as an admin.', ['Delete a product', 'Open the shop as a customer'], 'The product no longer appears in the catalog.', 'Pass'],
];
const uatCases: UatCase[] = UAT.map(([module, type, priority, scenario, preconditions, steps, expectedResult, status = 'Pending'], i) => ({
  id: `UAT_${String(i + 1).padStart(3, '0')}`, module, type, priority, scenario, preconditions, steps, expectedResult, status,
}));

const engines: EngineStatus[] = [
  { id: 'secrets', label: 'Secret detector', state: 'ok', message: 'Sample: 0 results in 84 files.' },
  { id: 'patterns', label: 'Static rules', state: 'ok', message: 'Sample: 6 results from the built-in rules.' },
  { id: 'npm-audit', label: 'npm audit', state: 'ok', message: 'Sample: 2 results from 1 package.json file.' },
  { id: 'semgrep', label: 'Semgrep', state: 'unavailable', message: 'Sample: shown as it appears when semgrep is not installed.' },
  { id: 'gitleaks', label: 'Gitleaks', state: 'unavailable', message: 'Sample: shown as it appears when gitleaks is not installed.' },
  { id: 'ai', label: 'Anthropic Claude audit', state: 'ok', message: 'Sample: 61 of 61 code files audited.' },
  { id: 'uat', label: 'UAT generator', state: 'ok', message: `Sample: ${uatCases.length} test cases.` },
];

// ---------- Whole-project view ----------
const MODULE: [RegExp, string][] = [[/admin/i, 'Admin'], [/auth|login/i, 'Auth'], [/checkout|pay/i, 'Payments'], [/order|cart/i, 'Orders'], [/product/i, 'Products'], [/chat|review/i, 'Messages'], [/\.rules$|\bdb\b/i, 'Database'], [/components/i, 'Shared interface'], [/lib|utils|middleware/i, 'Shared code'], [/package\.json|config|\.env|gitignore/i, 'Configuration']];
const moduleOf = (text: string) => MODULE.find(([re]) => re.test(text))?.[1] ?? 'App core';
for (const x of [...findings, ...forms, ...accessibility.issues, ...hygiene.issues]) x.module = moduleOf(x.file);
for (const e of endpoints) e.module = e.path === '/' ? 'Home' : moduleOf(e.path);
const link = (method: string, path: string, file: string, line: number, route: string | null, routeFile: string | null, data: string[], signIn = false): ApiLink => ({ method, path, file, line, state: route ? 'matched' : 'missing', route, routeFile, signIn, data, module: moduleOf(file) });
const project = (ai: boolean): ProjectReport => ({
  structure: 'Frontend and backend', stack: ['React', 'Vite', 'Node.js', 'Express', 'Prisma', 'Firestore', 'TypeScript'],
  parts: [{ path: '(root)', kind: 'Frontend', stack: ['React', 'Vite', 'TypeScript'] }, { path: 'server', kind: 'Backend', stack: ['Node.js', 'Express', 'Prisma'] }],
  coverage: {
    found: 496, scanned: 84, sourceFiles: 61,
    skipped: [{ reason: 'node_modules folder', files: 371, folders: 0 }, { reason: 'Images, fonts and media', files: 33, folders: 0 }, { reason: 'Style sheets', files: 6, folders: 0 }, { reason: 'Lockfiles', files: 2, folders: 0 }],
    languages: [{ name: 'TypeScript', files: 58, lines: 8_010 }, { name: 'JSON', files: 9, lines: 640 }, { name: 'Markdown', files: 6, lines: 410 }, { name: 'Other text', files: 11, lines: 260 }],
    ai: ai ? { eligible: 61, audited: 61, highRisk: 19, highRiskAudited: 19, requests: 4, failedRequests: 0, missedHighRisk: [] } : null,
    statement: `Sample: 61/61 source files statically scanned; ${ai ? '19/19 high-risk files and 42 other files deep-audited by Anthropic Claude.' : 'no files sent to an AI service.'}`,
  },
  modules: ([['Orders', 9, 1310], ['Payments', 6, 940], ['Products', 11, 1480], ['Auth', 7, 820], ['Admin', 5, 1390], ['Messages', 4, 510], ['Database', 3, 290], ['Shared interface', 14, 1150], ['Shared code', 9, 620], ['Configuration', 10, 480], ['App core', 6, 330]] as const).map(([name, files, lines]) => ({ name, files, lines })),
  folders: ([['server/routes', 12, 2210], ['server', 14, 1420], ['src/pages', 17, 2760], ['src/components', 19, 1530], ['src/lib', 8, 540], ['src', 4, 290], ['(root)', 10, 570]] as const).map(([name, files, lines]) => ({ name, files, lines })),
  links: {
    apiCalls: 5, matched: 4, uncalledRoutes: 2, collections: [{ name: 'carts', files: 2, rules: true, modules: ['Orders'] }],
    items: [
      link('POST', '/api/coupons/apply', 'src/pages/Checkout.tsx', 72, null, null, []), link('POST', '/api/checkout', 'src/pages/Checkout.tsx', 38, 'POST /api/checkout', 'server/routes/checkout.ts', ['order', 'product'], true),
      link('GET', '/api/orders/:id', 'src/pages/Order.tsx', 16, 'GET /api/orders/:id', 'server/routes/orders.ts', ['order']), link('POST', '/api/auth/login', 'src/pages/Login.tsx', 22, 'POST /api/auth/login', 'server/routes/auth.ts', ['user']),
      link('GET', '/api/products', 'src/pages/Home.tsx', 12, 'GET /api/products', 'server/routes/products.ts', ['product']),
    ],
  },
  supplyChain: { packages: 412, basis: 'package-lock.json of the project', deprecated: 1, unpinned: 0, installScripts: ['esbuild', 'prisma'], licenses: [
    { name: 'MIT', kind: 'permissive', packages: 361, examples: ['react', 'express', 'vite'] }, { name: 'ISC', kind: 'permissive', packages: 38, examples: ['semver', 'glob'] }, { name: 'Apache-2.0', kind: 'permissive', packages: 13, examples: ['typescript', 'prisma'] },
  ] },
});
for (const e of endpoints) if (/orders|checkout/.test(e.path) && e.method !== 'PAGE') e.data = ['order']; else if (/products/.test(e.path)) e.data = ['product']; else if (/auth/.test(e.path)) e.data = ['user'];
const disputed = findings.find((f) => f.source !== 'ai' && f.severity === 'Critical');
if (disputed) Object.assign(disputed, { aiDisputed: true, reviewNote: 'The project may still be in development, so this could be on purpose.' });
const PATCH = `Safe fixes by CodeSentinel AI (sample).

diff --git a/.gitignore b/.gitignore
--- a/.gitignore
+++ b/.gitignore
@@ -1,2 +1,3 @@
 node_modules
 dist
+.env
`;

const DAY = 86_400_000;
const pick = (...n: number[]) => n.map((i) => findings[i - 1]!);

function scan(id: string, projectName: string, daysAgo: number, list: Finding[], cases: UatCase[], summary: string, sourceType: 'zip' | 'github' = 'github', ai = true): FullScan {
  return toFullScan({
    scanId: id, projectName, sourceType, createdAt: new Date(Date.now() - daysAgo * DAY).toISOString(), durationMs: 94_000, summary,
    healthScore: 0, severityCounts: {} as never, categoryCounts: {} as never, // recomputed by toFullScan
    fileStats: { scanned: 84, ignored: 412, totalLines: 9_320, aiAudited: ai ? 61 : 0 }, findings: list, endpoints, forms, uatCases: cases, accessibility, hygiene, project: project(ai), patch: PATCH,
    aiProvider: ai ? 'Anthropic Claude' : null, aiModel: null,
    engines: ai ? engines : engines.map((e) => (e.id === 'ai' ? { id: 'ai', label: 'AI audit', state: 'skipped', message: 'Sample: not used. This was a static-only scan.' } : e)),
  }, true);
}

const MAIN_SUMMARY = 'The shop works, but it is not safe to launch. Buyers can set their own price at checkout, any visitor can read other customers\' orders, and the Firestore database is open to the public. One dependency does not exist on npm and could be claimed by an attacker. Fix the four critical issues first; each is a small change.';

export const demoScans = (): FullScan[] => [
  scan('demo-vibe-shop', 'vibe-shop', 0.1, findings, uatCases, MAIN_SUMMARY, 'zip'),
  scan('demo-booking-6', 'booking-app', 4, pick(13, 15, 16), uatCases.slice(4, 10), 'A quick check with the built-in rules, without AI. No critical or high issues were found. What remains is one slow admin page, swallowed payment errors and open cross-origin access.', 'github', false),
  scan('demo-booking-5', 'booking-app', 9, pick(8, 11, 12, 13, 15, 16), uatCases.slice(4, 10), 'No critical issues remain. The booking step can still be raced by two users.'),
  scan('demo-booking-4', 'booking-app', 15, pick(5, 8, 9, 11, 12, 13, 15, 16, 17), uatCases.slice(4, 9), 'Ownership checks were added. SQL injection in search is now the top priority.'),
  scan('demo-booking-3', 'booking-app', 22, pick(2, 5, 6, 8, 9, 10, 11, 12, 13, 15, 16, 17), uatCases.slice(4, 8), 'The database rules are fixed, but bookings can still be read by other users.'),
  scan('demo-booking-2', 'booking-app', 30, pick(2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17), [], 'First full audit. The database is open to the public, and several routes lack access checks.'),
];

/** Sample load test output: response times climb as users ramp up, with errors near the peak. */
export const demoLoadResult: LoadRunResult = (() => {
  const timeline = Array.from({ length: 60 }, (_, t) => {
    const load = Math.min(1, t / 20);
    const wave = Math.sin(t / 3.1) * 14 + Math.sin(t / 1.3) * 7;
    const spike = t > 41 && t < 48 ? 190 : 0;
    const p95 = Math.round(120 + load * 210 + wave + spike);
    return { t, p95, p99: Math.round(p95 * 1.5 + wave), rps: Math.round(4 + load * 42 + wave / 4), errorRate: spike ? 2.4 : 0 };
  });
  const requests = timeline.reduce((n, p) => n + p.rps, 0);
  return { summary: { p95: 412, p99: 655, avg: 188, max: 1240, requests, rps: Math.round(requests / 60), errorRate: 0.3 }, timeline };
})();
