import http from 'node:http';
import type { AddressInfo } from 'node:net';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';
import { config } from '../src/config.js';
import { assertLiveTarget, isForbiddenAddress, runLiveCheck } from '../src/services/liveCheck.js';

const SECRET = 'hunter2-live-value';
const seen: { method: string; url: string }[] = [];
const servers: http.Server[] = [];
const listen = (handler: http.RequestListener) => new Promise<string>((resolve) => {
  const s = http.createServer((req, res) => { seen.push({ method: req.method!, url: req.url! }); handler(req, res); });
  servers.push(s);
  s.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${(s.address() as AddressInfo).port}`));
});

let weak = '';
let safe = '';
beforeAll(async () => {
  weak = await listen((req, res) => {
    res.setHeader('X-Powered-By', 'Express');
    res.setHeader('Server', 'nginx/1.18.0');
    if (req.headers.origin) { res.setHeader('Access-Control-Allow-Origin', req.headers.origin); res.setHeader('Access-Control-Allow-Credentials', 'true'); }
    if (req.url === '/.env') return void res.setHeader('Content-Type', 'text/plain').end(`DB_PASSWORD=${SECRET}\n`);
    if (req.url === '/.git/config') return void res.end('[core]\n\trepositoryformatversion = 0\n');
    if (req.url === '/swagger.json') return void res.end('{"openapi":"3.0.0","paths":{}}');
    if (req.url === '/phpinfo.php') return void res.end('<title>PHP 8.1 - phpinfo()</title><h1>PHP Version 8.1</h1>Zend Engine');
    if (req.url === '/server-status') return void res.end('<title>Apache Status</title>Server uptime: 1 day');
    res.setHeader('Set-Cookie', [`session=${SECRET}; Path=/`, 'theme=dark; Secure; HttpOnly; SameSite=Lax', 'XSRF-TOKEN=abc; Secure; SameSite=Lax']);
    res.end('<!doctype html><title>Shop</title>');
  });
  safe = await listen((_req, res) => {
    // A single-page app answers every address with its start page.
    for (const [k, v] of Object.entries({ 'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'", 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Content-Type': 'text/html' })) res.setHeader(k, v);
    res.setHeader('Set-Cookie', 'sid=1; HttpOnly; Secure; SameSite=Strict');
    res.end('<!doctype html><title>App</title>\nAPP_KEY=not a leak');
  });
});
afterAll(() => { for (const s of servers) s.close(); });
const check = (url: string) => runLiveCheck(assertLiveTarget(url, false), new AbortController().signal);

describe('live app check', () => {
  it('reports headers, cookies, CORS, exposed files and versions', async () => {
    seen.length = 0;
    const { report, findings } = await check(weak);
    const titles = findings.map((f) => f.title);
    for (const name of ['Content-Security-Policy', 'X-Content-Type-Options', 'X-Frame-Options', 'Referrer-Policy']) expect(titles).toContain(`Header missing: ${name}`);
    expect(titles).toContain('Cookie "session" is missing HttpOnly, Secure, SameSite');
    expect(titles.filter((t) => t.startsWith('Cookie'))).toHaveLength(1);
    expect(titles).toContain('Headers show the software in use: X-Powered-By: Express, Server: nginx/1.18.0');
    expect(findings.find((f) => f.cwe === 'CWE-942')).toMatchObject({ severity: 'High', source: 'dast' });
    expect(findings.find((f) => f.file === `${weak}/.env`)).toMatchObject({ severity: 'Critical' });
    for (const file of ['/.git/config', '/swagger.json', '/phpinfo.php', '/server-status']) expect(report.checks.find((c) => c.name === `Exposed file ${file}`)!.status).toBe('fail');
    // HTTPS-only headers cannot be judged on a local HTTP address.
    expect(report.checks.find((c) => c.name === 'Strict-Transport-Security')!.status).toBe('skipped');
    expect(JSON.stringify({ report, findings })).not.toContain(SECRET);
    expect(seen.length).toBe(report.requests);
    expect(seen.length).toBeLessThanOrEqual(16);
    expect(seen.every((r) => r.method === 'GET' || r.method === 'HEAD')).toBe(true);
  });
  it('passes a well-configured site that answers every address', async () => {
    const { report, findings } = await check(safe);
    expect(findings).toEqual([]);
    expect(report.checks.filter((c) => c.status === 'fail')).toEqual([]);
  });
  it('does not leave the host when redirected', async () => {
    const away = await listen((_req, res) => { res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' }).end(); });
    const { report } = await check(away);
    expect(report.target).toBe(`${away}/`);
  });
  it('explains when nothing answers', async () => {
    await expect(check('http://127.0.0.1:9')).rejects.toMatchObject({ status: 422, code: 'target_unreachable' });
  });
});

describe('live check targets', () => {
  const before = { ...config };
  afterEach(() => { Object.assign(config, before); });
  it('refuses unusable and internal addresses', () => {
    for (const bad of ['shop', 'ftp://a.b', 'file:///etc/passwd', 'http://user:pw@localhost/', '']) expect(() => assertLiveTarget(bad, true)).toThrow(expect.objectContaining({ status: 400 }));
    for (const bad of ['http://169.254.169.254/', 'http://[::ffff:169.254.169.254]/', 'http://2852039166/', 'http://0.0.0.0/', 'http://[fe80::1]/']) expect(() => assertLiveTarget(bad, true)).toThrow(expect.objectContaining({ status: 403 }));
    expect(isForbiddenAddress('127.0.0.1')).toBe(false);
    expect(isForbiddenAddress('192.168.1.10')).toBe(false);
  });
  it('asks for permission outside this computer', () => {
    expect(() => assertLiveTarget('https://staging.example.com', false)).toThrow(expect.objectContaining({ code: 'not_authorized' }));
    expect(assertLiveTarget('https://staging.example.com/a?token=1#x', true).href).toBe('https://staging.example.com/a');
    expect(assertLiveTarget('http://localhost:3000', false).port).toBe('3000');
  });
  it('lets a shared server contact only listed hosts', () => {
    config.firebaseProjectId = 'demo';
    config.liveCheckHosts = ['staging.example.com'];
    expect(() => assertLiveTarget('http://localhost:4000', true)).toThrow(expect.objectContaining({ code: 'target_not_allowed' }));
    expect(assertLiveTarget('https://staging.example.com', false).hostname).toBe('staging.example.com');
  });
  it('answers over HTTP', async () => {
    const app = createApp();
    const { body } = await request(app).post('/api/live/check').set('Host', 'localhost:4000').send({ url: weak }).expect(200);
    expect(body.findings[0]).toMatchObject({ id: 'L_001', severity: 'Critical', module: 'Live app', source: 'dast' });
    await request(app).post('/api/live/check').set('Host', 'localhost:4000').send({ url: 'https://example.com' }).expect(403);
  });
});
