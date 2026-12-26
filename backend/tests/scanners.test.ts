import { Readable } from 'node:stream';
import { describe, expect, it } from 'vitest';
import { groundFindings, locateSnippet } from '../src/services/aiAuditor.js';
import { parseAudit, parseManifest } from '../src/services/depAudit.js';
import { shouldKeep } from '../src/services/fileFilter.js';
import { parseGithubUrl } from '../src/services/githubFetcher.js';
import { parseK6Csv } from '../src/services/k6Runner.js';
import { scanFile } from '../src/services/staticRules.js';
import { extractEndpoints, extractForms } from '../src/services/routeExtractor.js';
import { healthScore } from '../src/services/scoring.js';
import { redactSecrets, scanSecrets } from '../src/services/secretScanner.js';
import type { Finding } from '../src/types.js';
import { chunkFiles } from '../src/utils/tokenChunker.js';

const file = (path: string, content: string) => ({ path, content });
// Assembled at runtime so this repository does not itself contain secret-shaped strings.
const AWS = ['AKIA', 'Q3EGRTZX7WPLM2NB'].join('');
const STRIPE = ['sk', 'live', '9aK2mQ8xZ4vT7nB1cR5wY3uJ'].join('_');

describe('secret scanner', () => {
  it('finds secrets at the right line and never repeats the value', () => {
    const found = scanSecrets([file('a.ts', `const a = 1;\nconst k = "${AWS}";\nconst s = '${STRIPE}';`)]);
    expect(found.map((f) => [f.severity, f.line])).toEqual([['Critical', 2], ['Critical', 3]]);
    expect(JSON.stringify(found)).not.toContain(AWS);
    expect(JSON.stringify(found)).not.toContain(STRIPE);
  });
  it('ignores placeholders and templates', () => {
    expect(scanSecrets([
      file('a.ts', 'const password = "your-password-here"; const apiKey = "changeme123"; const secret = process.env.SECRET; const passwordLabel = "Password";'),
      file('.env.example', 'JWT_SECRET=replace-with-a-long-random-value'),
    ])).toEqual([]);
  });
  it('checks env files and database URLs', () => {
    const found = scanSecrets([file('.env', 'PORT=3000\nJWT_SECRET=h8Kq2Lm9Xz4vWp7T'), file('db.js', 'connect("postgres://app:Xk29sLqP@db.host/app")')]);
    expect(found.map((f) => f.file)).toEqual(['.env', 'db.js']);
  });
  it('redacts every secret and keeps line numbers', () => {
    const key = ['-----BEGIN ', 'PRIVATE KEY-----\nMIIEvQIBADANBg\nkqhkiG9w0BAQ\n-----END ', 'PRIVATE KEY-----'].join('');
    const input = `const k = "${AWS}";\nconst p = \`${key}\`;\nconst z = "${STRIPE}";`;
    const { content } = redactSecrets(file('a.ts', input));
    for (const s of [AWS, STRIPE, 'MIIEvQ', 'kqhkiG9']) expect(content).not.toContain(s);
    expect(content.split('\n').length).toBe(input.split('\n').length);
  });
});

describe('pattern rules', () => {
  it.each([
    ['firestore.rules', 'allow read, write: if true;', 'CWE-284'],
    ['a.ts', 'db.query(`SELECT * FROM users WHERE id = ${id}`)', 'CWE-89'],
    ['a.ts', 'db.query("SELECT * FROM users WHERE id = " + id)', 'CWE-89'],
    ['a.ts', "const s = process.env.JWT_SECRET || 'dev'", 'CWE-1188'],
    ['a.ts', 'exec(`rm ${name}`)', 'CWE-78'],
    ['a.ts', 'try { x() } catch (e) {}', 'CWE-390'],
  ])('%s: %s', (path, code, cwe) => { expect(scanFile(file(path, code)).map((f) => f.cwe)).toContain(cwe); });
  it('stays quiet on safe code', () => {
    expect(scanFile(file('a.ts', 'db.query("SELECT * FROM users WHERE id = $1", [id]);\nconst s = process.env.JWT_SECRET;\nregex.exec(value);\nexecFile("ls", [dir]);'))).toEqual([]);
  });
});

it('filters files', () => {
  expect(['src/a.ts', 'package.json', '.env', '.env.local', 'firestore.rules', 'Dockerfile'].every(shouldKeep)).toBe(true);
  expect(['node_modules/a/i.js', 'x/dist/a.js', 'yarn.lock', 'a.min.js', 'a.png', '.git/config', '.npmrc'].some(shouldKeep)).toBe(false);
});

describe('GitHub URLs', () => {
  it('parses repositories and branches', () => {
    expect(parseGithubUrl('https://github.com/a/b.git')).toEqual({ owner: 'a', repo: 'b', branch: null });
    expect(parseGithubUrl('https://github.com/a/b/tree/feat/x')).toEqual({ owner: 'a', repo: 'b', branch: 'feat/x' });
  });
  it.each(['http://github.com/a/b', 'https://github.com.evil.io/a/b', 'https://x@github.com/a/b', 'https://github.com/a', 'file:///etc', 'https://github.com:8080/a/b', 'https://github.com/a/b/tree/..%2f..', 'nope'])(
    'rejects %s', (u) => { expect(() => parseGithubUrl(u)).toThrow(/public repository/); });
});

describe('dependency audit', () => {
  it('drops specs that could reach the host or its network', () => {
    const m = parseManifest(file('package.json', JSON.stringify({ dependencies: { ok: '^1.0.0', a: 'file:../../etc', b: 'git+ssh://h/x', c: 'http://10.0.0.1/x.tgz', '../d': '1', e: 'user/repo', f: 'npm:g@1' } })))!;
    expect(m.dependencies).toEqual({ ok: '^1.0.0' });
    expect(m.skipped).toHaveLength(6);
  });
  it('reports the vulnerable package, not its parents', () => {
    const m = parseManifest(file('package.json', '{\n"dependencies": {\n"lodash": "4.17.0"}}'))!;
    const found = parseAudit({ vulnerabilities: {
      lodash: { name: 'lodash', severity: 'high', isDirect: true, range: '<4.17.21', effects: ['parent'], fixAvailable: true, via: [{ title: 'Injection', url: 'u', severity: 'high', cwe: ['CWE-77'], range: '<4' }] },
      parent: { name: 'parent', severity: 'high', isDirect: false, range: '*', effects: [], fixAvailable: true, via: ['lodash'] },
    } }, m);
    expect(found).toHaveLength(1);
    expect(found[0]).toMatchObject({ severity: 'High', line: 3, cwe: 'CWE-77' });
  });
});

it('extracts routes with mount prefixes, across frameworks', () => {
  const e = extractEndpoints([
    file('src/app.ts', "import users from './routes/users.js';\nconst { orders } = require('./routes/orders');\napp.use('/api/users', auth, users);\napp.use('/api/orders', orders);\napp.get('/health', h);"),
    file('src/routes/users.ts', "router.get('/', list);\nrouter.delete('/:id', requireAuth, del);"),
    file('src/routes/orders.js', "router.post(\n  '/',\n  auth.required,\n  async (req, res) => {});"),
    file('app/(shop)/api/items/[id]/route.ts', 'export async function GET() {}\nexport const POST = x;'),
    file('api.py', '@app.route("/login", methods=["POST"])\ndef a(): pass\n@router.get("/u/{user_id}")\ndef b(): pass'),
  ]);
  expect(e.map((x) => `${x.method} ${x.path}`).sort()).toEqual(['DELETE /api/users/:id', 'GET /api/items/:id', 'GET /api/users', 'GET /health', 'GET /u/:user_id', 'POST /api/items/:id', 'POST /api/orders', 'POST /login'].sort());
  expect(e.filter((x) => x.authHint).map((x) => x.path)).toEqual(expect.arrayContaining(['/api/users/:id', '/api/orders']));
  expect(e.find((x) => x.path === '/health')!.authHint).toBe(false);
  expect(extractForms([file('L.tsx', '<form><input type="email" name="email" /><input name="pw" /></form>')])).toEqual([{ file: 'L.tsx', fields: ['email', 'pw'] }]);
});

describe('grounding model output', () => {
  const src = file('src/a.ts', 'line one\n  const x = req.body.price;\n  save(x);\nend');
  const base = { title: 't', severity: 'High' as const, category: 'Security' as const, cwe: 'CWE-20: x', file: 'src/a.ts', line: 90, confidence: 90, explanation: '', recommendation: '', before: 'const x = req.body.price;', after: 'const x = lookup();' };
  const files = new Map([[src.path, src]]);
  it('corrects the line and attaches a verified diff', () => {
    expect(groundFindings([base], files)[0]).toMatchObject({ line: 2, cwe: 'CWE-20', fix: { startLine: 2 }, confidence: 90 });
  });
  it('drops unknown files, and diffs whose original code does not exist', () => {
    expect(groundFindings([{ ...base, file: 'nope.ts' }], files)).toEqual([]);
    expect(groundFindings([{ ...base, before: 'invented();' }], files)[0]).toMatchObject({ fix: null, confidence: 63 });
    expect(groundFindings([{ ...base, before: 'invented();', confidence: 50 }], files)).toEqual([]);
  });
  it('prefers the match nearest the claimed line', () => { expect(locateSnippet('a\nb\na\nb\na', 'a', 5)).toBe(5); });
});

it('chunks by budget, keeps line numbers, and reports what was skipped', () => {
  const big = file('big.ts', Array.from({ length: 1000 }, (_, i) => `const v${i} = ${i};`).join('\n'));
  const { chunks, skipped } = chunkFiles([big, file('huge.ts', 'x'.repeat(1900).concat('\n').repeat(100)), file('s.ts', 'ok')], 2000, 15_000);
  expect(skipped).toEqual(['huge.ts']);
  expect(chunks.every((c) => c.tokens <= 2100)).toBe(true);
  const numbered = chunks.flatMap((c) => c.parts).filter((p) => p.path === 'big.ts').flatMap((p) => p.text.split('\n'));
  expect(numbered).toHaveLength(1000);
  expect(numbered[999]).toBe('1000| const v999 = 999;');
});

it('scores health', () => {
  const f = (severity: Finding['severity'], extra = {}) => ({ severity, confidence: 100, ...extra }) as Finding;
  expect(healthScore([])).toBe(100);
  expect(healthScore([f('Critical')])).toBe(60);
  expect(healthScore([f('Critical', { likelyFalsePositive: true })])).toBe(100);
  expect(healthScore(Array(20).fill(f('Critical')))).toBeLessThan(5);
});

it('parses k6 CSV output', async () => {
  const csv = ['metric_name,timestamp,metric_value,name', ...Array.from({ length: 100 }, (_, i) => `http_req_duration,${1000 + Math.floor(i / 50)},${i + 1},"x"`), 'http_req_failed,1000,1,"x"', 'vus,1000,5,'].join('\n');
  const r = await parseK6Csv(Readable.from([csv]));
  expect(r.summary).toEqual({ p95: 95, p99: 99, avg: 50.5, max: 100, requests: 100, rps: 50, errorRate: 1 });
  expect(r.timeline).toEqual([{ t: 0, p95: 48, p99: 50, rps: 50, errorRate: 2 }, { t: 1, p95: 98, p99: 100, rps: 50, errorRate: 0 }]);
});
