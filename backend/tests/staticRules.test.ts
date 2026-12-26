import { describe, expect, it } from 'vitest';
import type { SourceFile } from '../src/services/fileFilter.js';
import { extractRoutes } from '../src/services/routeExtractor.js';
import { scanSecrets } from '../src/services/secretScanner.js';
import { scanFile, scanStatic } from '../src/services/staticRules.js';
import { maskComments } from '../src/utils/sourceText.js';
import { PLANTED, PLANTED_SECRETS, plantedApp } from './fixtures/plantedApp.js';

const cwes = (path: string, content: string) => scanFile({ path, content }).map((f) => f.cwe);
const audit = (...files: SourceFile[]) => scanStatic(files, extractRoutes(files));

describe('planted bugs', async () => {
  const found = [...scanSecrets(plantedApp), ...await audit(...plantedApp)];
  it.each(PLANTED)('finds %s:%i (%s)', (file, line, cwe) => {
    expect(found.filter((f) => f.file === file && f.line === line).map((f) => f.cwe)).toContain(cwe);
  });
  it('explains every finding, and never repeats a secret', () => {
    for (const f of found) {
      expect(f.explanation.length).toBeGreaterThan(20);
      expect(f.recommendation.length).toBeGreaterThan(10);
      expect(['Critical', 'High', 'Medium', 'Low']).toContain(f.severity);
    }
    for (const s of PLANTED_SECRETS) expect(JSON.stringify(found)).not.toContain(s);
  });
  it('attaches fixes whose original lines exist in the file', () => {
    const fixes = found.filter((f) => f.fix);
    expect(fixes.length).toBeGreaterThan(0);
    for (const f of fixes) expect(plantedApp.find((x) => x.path === f.file)!.content.split('\n')[f.fix!.startLine - 1]).toBe(f.fix!.before);
    expect(found.find((f) => f.cwe === 'CWE-295')!.fix!.after).toContain('rejectUnauthorized: true');
  });
});

describe('rules', () => {
  it.each([
    ['a.js', 'el.innerHTML = value;', 'CWE-79'], ['a.js', 'document.write(name)', 'CWE-79'], ['a.js', 'new Function(code)()', 'CWE-95'],
    ['a.js', 'User.findOne({ email: req.body.email })', 'CWE-943'], ['a.js', 'User.find(req.query)', 'CWE-943'],
    ['a.js', 'fetch(req.query.url)', 'CWE-918'], ['a.js', 'res.redirect(req.query.next)', 'CWE-601'], ['a.js', 'User.create({ ...req.body })', 'CWE-915'],
    ['a.js', 'const { role } = req.body;', 'CWE-269'], ['a.js', 'items.forEach(async (i) => { await save(i); })', 'CWE-662'],
    ['a.js', 'try { x() } catch (e) { return { success: true } }', 'CWE-393'], ['a.js', 'console.log(`t ${accessToken}`)', 'CWE-532'],
    ['a.js', 'if (user.password === password) ok();', 'CWE-256'], ['a.js', "const skipAuth = true;", 'CWE-798'], ['a.js', 'fetchAll().catch(() => {})', 'CWE-390'],
    ['a.php', '$r = shell_exec("ping " . $host);', 'CWE-78'], ['a.php', 'eval($code);', 'CWE-95'],
    ['a.py', 'requests.get(u, verify=False)', 'CWE-295'], ['a.py', 'app.run(debug=True)', 'CWE-489'], ['a.py', 'cursor.execute("SELECT * FROM t WHERE a = %s" % a)', 'CWE-89'],
    ['a.sql', 'CREATE POLICY p ON t USING (true);', 'CWE-284'], ['a.sql', "CREATE USER a IDENTIFIED BY 'hunter22';", 'CWE-798'],
  ])('%s: %s', (path, code, cwe) => { expect(cwes(path, code)).toContain(cwe); });

  it.each([
    ['a.js', '// eval(x); db.query(`SELECT * FROM t WHERE id = ${id}`)'], ['a.js', "/* cors({ origin: '*' }) */"],
    ['a.js', "el.innerHTML = '';"], ['a.js', 'el.innerHTML = DOMPurify.sanitize(html);'], ['a.js', "console.log('Token refreshed', count);"],
    ['a.js', "if (user.role === 'admin') allow();"], ['a.js', "if (errors.password === undefined) ok();"], ['a.js', 'const rows = await sql`SELECT * FROM t WHERE id = ${id}`;'],
    ['a.js', 'const url = "https://a.b/c"; res.redirect("/home");'], ['a.js', 'if (values.password === confirmPassword) next();'], ['a.js', 'console.log(maxTokens, inputTokens)'],
    ['a.js', 'const body = await res.json().catch(() => null);'],
    ['a.py', 'cursor.execute("SELECT * FROM t WHERE id = %s", (id,))'], ['a.py', 'yaml.load(f, Loader=yaml.SafeLoader)'], ['a.py', 'value = ast.literal_eval(text)'],
    ['a.php', "echo htmlspecialchars($_GET['q']);"], ['a.php', "$s = $pdo->prepare('SELECT * FROM t WHERE id = ?'); $s->exec($x);"],
    ['a.sql', 'UPDATE t SET a = 1 WHERE id = 2;\nDELETE FROM t WHERE id = 3;'],
  ])('stays quiet on %s: %s', (path, code) => { expect(scanFile({ path, content: code })).toEqual([]); });

  it('keeps offsets when hiding comments, and is not fooled by strings', () => {
    const src = 'const u = "http://x"; // gone\nconst r = /["\'`]/; /* two\nlines */ keep();';
    const masked = maskComments('a.js', src);
    expect(masked).toHaveLength(src.length);
    expect(masked).toContain('"http://x"');
    expect(masked).toContain('keep();');
    expect(masked).not.toMatch(/gone|two|lines/);
  });
});

describe('route checks', () => {
  const titles = async (content: string) => (await audit({ path: 'r.js', content })).map((f) => f.cwe);
  it('reports open write and admin routes', async () => {
    expect(await titles("router.post('/posts', async (req, res) => { await save(); });")).toContain('CWE-862');
    expect(await titles("router.get('/admin/users', (req, res) => list(res));")).toContain('CWE-862');
  });
  it.each([
    "router.post('/posts', requireAuth, (req, res) => {});", "router.use(requireAuth);\nrouter.post('/posts', (req, res) => {});",
    "router.post('/posts', (req, res) => { if (!req.user) return res.status(401).end(); });", "router.post('/register', limiter, (req, res) => {});", "router.get('/products', (req, res) => {});",
  ])('accepts %s', async (code) => { expect(await titles(code)).not.toContain('CWE-862'); });
  it('does not mistake authors for auth', async () => { expect(await titles("router.post('/authors', authorController.create);")).toContain('CWE-862'); });
  it('sees middleware applied where a router is mounted', async () => {
    const files = [{ path: 'app.js', content: "import posts from './posts.js';\napp.use('/api/posts', requireAuth, posts);" }, { path: 'posts.js', content: "router.post('/', (req, res) => {});" }];
    expect(extractRoutes(files)[0]).toMatchObject({ path: '/api/posts', authHint: true });
    expect((await audit(...files)).map((f) => f.cwe)).not.toContain('CWE-862');
  });
  it('reports missing ownership checks only when the user is ignored', async () => {
    expect(await titles("router.get('/orders/:id', requireAuth, async (req, res) => { res.json(await db.order.findUnique(req.params.id)); });")).toContain('CWE-639');
    expect(await titles("router.get('/orders/:id', requireAuth, async (req, res) => { res.json(await db.order.findFirst({ id: req.params.id, userId: req.user.id })); });")).not.toContain('CWE-639');
  });
  it('reads React Router, Next.js, chained and Laravel routes', () => {
    const list = extractRoutes([
      { path: 'src/App.tsx', content: "createBrowserRouter([{ path: '/cart', element: <Cart /> }]);\n<Route path=\"/orders/:id\" element={<Order />} />" },
      { path: 'app/blog/[slug]/page.tsx', content: 'export default function Page() {}' },
      { path: 'x.js', content: "router.route('/things').get(list).post(requireAuth, create);" },
      { path: 'routes/api.php', content: "Route::post('/users/{id}', [C::class, 'x'])->middleware('auth:sanctum');" },
    ]).map((r) => `${r.method} ${r.path} ${r.authHint}`);
    expect(list).toEqual(['PAGE /cart false', 'PAGE /orders/:id false', 'PAGE /blog/:slug false', 'GET /things false', 'POST /things true', 'POST /api/users/:id true']);
  });
});

it('scans a large awkward file quickly', () => {
  const started = Date.now();
  for (const unit of ["'", '`SELECT a ', 'catch(e){', '{a:', '"SELECT x ', ' ']) for (const path of ['a.js', 'a.php', 'a.sql', 'a.py']) scanFile({ path, content: unit.repeat(Math.floor(200_000 / unit.length)) });
  expect(Date.now() - started).toBeLessThan(8000);
});
