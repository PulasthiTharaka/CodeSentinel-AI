import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { config, localPathScans } from '../config.js';
import type { EngineStatus, LiveCheck, LiveReport } from '../types.js';
import { HttpError } from '../utils/errors.js';
import { mapLimit } from '../utils/concurrency.js';
import { finding, type Meta } from './rule.js';
import type { RawFinding } from './secretScanner.js';

/** Looks at a running site from the outside. Sends a small, fixed number of GET and HEAD requests, and changes nothing. */
const TIMEOUT_MS = 8000;
const MAX_BODY = 64 * 1024;
const EVIL = 'https://evil.example';

const isLoopback = (host: string) => /^(?:localhost|.*\.localhost|127(?:\.\d+){3}|::1)$/i.test(host);
const hostOf = (url: URL) => url.hostname.replace(/^\[|\]$/g, '');

/** Cloud servers keep their own credentials at link-local addresses. No website lives there. */
export function isForbiddenAddress(address: string): boolean {
  const ip = address.toLowerCase().replace(/^::ffff:(?=\d+\.)/, '');
  if (net.isIPv4(ip)) return /^(?:169\.254\.|0\.|22[4-9]\.|2[3-5]\d\.)/.test(ip) || ip === '100.100.100.200';
  // Also the mapped form with hexadecimal digits, ::ffff:a9fe:a9fe.
  return /^fe[89ab]/.test(ip) || /^ff/.test(ip) || ip === '::' || ip === 'fd00:ec2::254' || /^::ffff:a9fe:/.test(ip);
}

/** Check an address typed by the user. A shared server only checks the hosts its owner listed. */
export function assertLiveTarget(input: string, authorized: boolean): URL {
  const bad = (message: string) => new HttpError(400, message, 'bad_target');
  let url: URL;
  try { url = new URL(input.trim()); } catch { throw bad('Enter the full address, such as http://localhost:3000.'); }
  if (!/^https?:$/.test(url.protocol)) throw bad('The address must start with http:// or https://.');
  if (url.username || url.password) throw bad('Leave the user name and password out of the address.');
  const host = hostOf(url);
  if (net.isIP(host) && isForbiddenAddress(host)) throw new HttpError(403, 'That address belongs to the network itself, not to a website.', 'target_not_allowed');
  const listed = config.liveCheckHosts.includes(host.toLowerCase());
  if (!localPathScans() && !listed) throw new HttpError(403, `This server may only check: ${config.liveCheckHosts.join(', ') || 'no sites'}. Its owner can add hosts to LIVE_CHECK_ALLOWED_HOSTS.`, 'target_not_allowed');
  if (!isLoopback(host) && !listed && !authorized) throw new HttpError(403, 'Confirm that you own this site or have permission to test it.', 'not_authorized');
  url.search = '';
  url.hash = '';
  return url;
}

interface Answer { status: number; headers: http.IncomingHttpHeaders; body: string; url: URL }

/** Resolve the name here, so that the address that was checked is also the one that is used. */
const lookup: net.LookupFunction = (hostname, options, callback) => {
  dns.lookup(hostname, { ...options, all: true }, (err, addresses) => {
    if (err) return callback(err, '', 0);
    if (!addresses.length || addresses.some((a) => isForbiddenAddress(a.address))) return callback(Object.assign(new Error('Address not allowed'), { code: 'EFORBIDDEN' }), '', 0);
    if (options.all) return callback(null, addresses);
    callback(null, addresses[0]!.address, addresses[0]!.family);
  });
};

function send(url: URL, method: 'GET' | 'HEAD', headers: Record<string, string>, signal: AbortSignal, trustAny: boolean): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const lib = url.protocol === 'https:' ? https : http;
    const req = lib.request(url, {
      method, lookup, signal: AbortSignal.any([signal, AbortSignal.timeout(TIMEOUT_MS)]), agent: false,
      headers: { 'User-Agent': 'CodeSentinel-LiveCheck/1.0', Accept: '*/*', ...headers },
      // An untrusted certificate is reported, and nothing private is ever sent, so the other checks can go on.
      ...(trustAny ? { rejectUnauthorized: false } : {}),
    }, (res) => {
      const parts: Buffer[] = [];
      let size = 0;
      const done = () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(parts).toString('utf8').slice(0, MAX_BODY), url });
      res.on('data', (d: Buffer) => { size += d.length; parts.push(d); if (size > MAX_BODY) { done(); res.destroy(); } });
      res.on('end', done);
      res.on('error', reject);
    });
    req.on('error', reject);
    req.end();
  });
}

interface ExposedFile { path: string; found: (body: string, type: string) => boolean; meta: Pick<Meta, 'title' | 'severity' | 'cwe' | 'confidence' | 'explanation' | 'recommendation'> }
/** A page that answers every address with the start page is not a leak, so the content has to look right too. */
const EXPOSED: ExposedFile[] = [
  { path: '/.env', found: (b, t) => !/html/.test(t) && !/^\s*</.test(b) && /^\s*(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*=/m.test(b), meta: { title: 'The .env file can be downloaded', severity: 'Critical', cwe: 'CWE-538', confidence: 97, explanation: 'Anyone can read the passwords and keys of this app in a browser.', recommendation: 'Block the file on the web server now, then replace every secret in it. Serve only the build folder.' } },
  { path: '/.git/config', found: (b) => /^\s*\[core\]/m.test(b), meta: { title: 'The .git folder can be downloaded', severity: 'High', cwe: 'CWE-538', confidence: 97, explanation: 'Free tools rebuild the whole source code and its history from this folder, including secrets that were deleted later.', recommendation: 'Block /.git on the web server, and deploy the build output instead of the repository.' } },
  { path: '/swagger.json', found: (b) => /^\s*\{/.test(b) && /"(?:swagger|openapi)"\s*:/.test(b), meta: { title: 'The API description is public', severity: 'Low', cwe: 'CWE-497', confidence: 88, explanation: 'It lists every endpoint and parameter, which saves an attacker the search. That is fine for a public API.', recommendation: 'Require sign-in for it, or turn it off in production.' } },
  { path: '/phpinfo.php', found: (b) => /<title>[^<]*phpinfo\(\)|PHP Version\s*<?/i.test(b) && /phpinfo|PHP License|Zend Engine/i.test(b), meta: { title: 'A phpinfo page is public', severity: 'Medium', cwe: 'CWE-497', confidence: 95, explanation: 'It shows versions, paths and environment variables, which can include secrets.', recommendation: 'Delete the file.' } },
  { path: '/server-status', found: (b) => /Apache (?:Server )?Status|Server uptime:/i.test(b), meta: { title: 'The server status page is public', severity: 'Medium', cwe: 'CWE-497', confidence: 95, explanation: 'It lists the addresses that visitors are opening right now, including links that contain tokens.', recommendation: 'Limit /server-status to local requests.' } },
];

export async function runLiveCheck(target: URL, signal: AbortSignal): Promise<{ report: LiveReport; findings: RawFinding[]; status: EngineStatus }> {
  const checks: LiveCheck[] = [];
  const findings: RawFinding[] = [];
  let requests = 0;
  let trustAny = false;
  const origin = target.origin;
  const local = isLoopback(hostOf(target));
  const at = (url: URL | string) => (typeof url === 'string' ? new URL(url, origin).href : url.href).slice(0, 300);
  const add = (meta: Omit<Meta, 'category'>, where: URL | string) => findings.push({ ...finding({ ...meta, category: 'Security' }, at(where), 1), source: 'dast' });
  const ask = (url: URL, method: 'GET' | 'HEAD' = 'GET', headers: Record<string, string> = {}) => { requests++; return send(url, method, headers, signal, trustAny); };

  let page: Answer;
  try {
    page = await ask(target);
  } catch (err) {
    if (signal.aborted) throw err;
    const code = (err as NodeJS.ErrnoException).code ?? '';
    if (code === 'EFORBIDDEN') throw new HttpError(403, 'That name leads to an address that may not be checked.', 'target_not_allowed');
    if (!/CERT|SELF_SIGNED|UNABLE_TO|ERR_TLS/i.test(code)) throw new HttpError(422, `${origin} did not answer. Check that the app is running and the address is right.`, 'target_unreachable');
    trustAny = true;
    checks.push({ name: 'Certificate', status: 'fail', detail: 'Browsers do not trust the certificate.' });
    if (!local) add({ title: 'The certificate is not trusted', severity: 'High', cwe: 'CWE-295', confidence: 92, explanation: 'The certificate is expired, self-signed or made for another name. Visitors see a warning, and learn to click it away.', recommendation: 'Install a valid certificate, for example from Let\'s Encrypt.' }, target);
    page = await ask(target).catch(() => { throw new HttpError(422, `${origin} did not answer.`, 'target_unreachable'); });
  }
  // Follow only inside the same host, so the check never wanders off to another site.
  for (let hops = 0; hops < 3 && page.status >= 300 && page.status < 400 && page.headers.location; hops++) {
    let next: URL;
    try { next = new URL(page.headers.location, page.url); } catch { break; }
    if (next.hostname !== target.hostname || !/^https?:$/.test(next.protocol)) break;
    const cookies = page.headers['set-cookie'] ?? [];
    page = await ask(next).catch(() => page);
    page.headers['set-cookie'] = [...cookies, ...(page.headers['set-cookie'] ?? [])];
    if (page.url !== next) break;
  }

  const h = (name: string): string => { const v = page.headers[name]; return Array.isArray(v) ? v.join(', ') : v ?? ''; };
  const encrypted = page.url.protocol === 'https:';
  if (!checks.length) checks.push({ name: 'Encryption', status: encrypted || local ? 'pass' : 'fail', detail: encrypted ? 'The site uses HTTPS.' : local ? 'Plain HTTP, which is normal on this computer.' : 'The site uses plain HTTP.' });
  if (!encrypted && !local) add({ title: 'The site is served without HTTPS', severity: 'High', cwe: 'CWE-319', confidence: 95, explanation: 'Passwords and cookies cross the network readable for anyone in between.', recommendation: 'Serve the site over HTTPS, and send HTTP visitors there.' }, page.url);

  // ---------- Headers ----------
  const csp = h('content-security-policy');
  const header = (name: string, ok: boolean, good: string, missing: string, meta: Omit<Meta, 'category' | 'confidence'>) => {
    checks.push({ name, status: ok ? 'pass' : 'fail', detail: ok ? good : missing });
    if (!ok) add({ ...meta, confidence: 95 }, page.url);
  };
  header('Content-Security-Policy', csp !== '', 'Sent.', 'Not sent.', { title: 'Header missing: Content-Security-Policy', severity: 'Medium', cwe: 'CWE-693', explanation: 'Without it, a single cross-site scripting mistake can load and run any script.', recommendation: 'Start with a policy in report-only mode, then enforce it.', example: "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" });
  if (encrypted) header('Strict-Transport-Security', /max-age=\s*"?[1-9]/i.test(h('strict-transport-security')), 'Sent.', 'Not sent, or switched off with max-age=0.', { title: 'Header missing: Strict-Transport-Security', severity: 'Medium', cwe: 'CWE-319', explanation: 'The first visit can still be redirected to plain HTTP by someone on the same network.', recommendation: 'Send it on every HTTPS answer.', example: 'Strict-Transport-Security: max-age=31536000; includeSubDomains' });
  else checks.push({ name: 'Strict-Transport-Security', status: 'skipped', detail: 'Browsers use it only over HTTPS. Check your staging address too.' });
  header('X-Content-Type-Options', /^\s*nosniff/i.test(h('x-content-type-options')), 'Set to nosniff.', 'Not set to nosniff.', { title: 'Header missing: X-Content-Type-Options', severity: 'Low', cwe: 'CWE-693', explanation: 'Browsers may guess that an uploaded text or image is a script, and run it.', recommendation: 'Send X-Content-Type-Options: nosniff.' });
  const frames = /frame-ancestors/i.test(csp) || /^\s*(?:DENY|SAMEORIGIN)/i.test(h('x-frame-options'));
  header('X-Frame-Options', frames, /frame-ancestors/i.test(csp) ? 'Covered by frame-ancestors in the content policy.' : 'Sent.', 'Not sent, and no frame-ancestors rule.', { title: 'Header missing: X-Frame-Options', severity: 'Medium', cwe: 'CWE-1021', explanation: 'Another site can show this one in an invisible frame and trick people into clicking its buttons.', recommendation: 'Send X-Frame-Options: DENY, or frame-ancestors in the content policy.' });
  header('Referrer-Policy', h('referrer-policy') !== '', `Set to ${h('referrer-policy').slice(0, 60)}.`, 'Not sent.', { title: 'Header missing: Referrer-Policy', severity: 'Low', cwe: 'CWE-200', explanation: 'Addresses inside the app, which can hold IDs or tokens, may be passed on to other sites.', recommendation: 'Send Referrer-Policy: strict-origin-when-cross-origin, or no-referrer.' });

  // ---------- Versions ----------
  const powered = h('x-powered-by');
  const server = h('server');
  const tells = [powered && `X-Powered-By: ${powered}`, /\d/.test(server) && `Server: ${server}`].filter(Boolean).map((s) => String(s).slice(0, 80));
  checks.push({ name: 'Version disclosure', status: tells.length ? 'fail' : 'pass', detail: tells.length ? tells.join(', ') : 'No versions shown.' });
  if (tells.length) add({ title: `Headers show the software in use: ${tells.join(', ')}`, severity: 'Low', cwe: 'CWE-497', confidence: 95, explanation: 'Automated attacks look for exactly these names and versions.', recommendation: powered ? "Remove the header. In Express: app.disable('x-powered-by')." : 'Turn off version details in the web server, such as server_tokens off in nginx.' }, page.url);

  // ---------- Cookies ----------
  const cookies = page.headers['set-cookie'] ?? [];
  const weak: string[] = [];
  const seen = new Set<string>();
  for (const c of cookies.slice(0, 20)) {
    const [pair, ...attributes] = c.split(';');
    // Only the name is used. The value can be a live session.
    const name = pair!.split('=')[0]!.trim().slice(0, 60);
    if (seen.has(name)) continue;
    seen.add(name);
    const has = (a: string) => attributes.some((x) => x.trim().toLowerCase().split('=')[0] === a);
    const session = /sess|sid\b|auth|token|jwt|remember|login/i.test(name) && !/csrf|xsrf/i.test(name);
    const missing = [
      // Scripts have to read a CSRF cookie, that is how it works.
      !has('httponly') && !/csrf|xsrf/i.test(name) && 'HttpOnly', !has('secure') && 'Secure', !has('samesite') && 'SameSite'].filter((x) => x !== false);
    if (!missing.length) continue;
    weak.push(`${name}: ${missing.join(', ')}`);
    add({
      title: `Cookie "${name}" is missing ${missing.join(', ')}`, severity: session && missing.some((m) => m !== 'Secure' || !local) ? 'Medium' : 'Low', cwe: missing.includes('HttpOnly') ? 'CWE-1004' : missing.includes('Secure') ? 'CWE-614' : 'CWE-1275', confidence: 92,
      explanation: [missing.includes('HttpOnly') && 'Without HttpOnly, an injected script can read the cookie.', missing.includes('Secure') && 'Without Secure, it is also sent over plain HTTP.', missing.includes('SameSite') && 'Without SameSite, some browsers send it with requests started by other websites.'].filter(Boolean).join(' '),
      recommendation: `Add ${missing.map((m) => (m === 'SameSite' ? 'SameSite=Lax' : m)).join(', ')} where the cookie is set.`, example: "res.cookie('session', id, { httpOnly: true, secure: true, sameSite: 'lax' });",
    }, page.url);
  }
  checks.push(cookies.length ? { name: 'Cookie flags', status: weak.length ? 'fail' : 'pass', detail: weak.length ? weak.join('; ').slice(0, 400) : `${seen.size} checked, all flags set.` } : { name: 'Cookie flags', status: 'skipped', detail: 'The start page sets no cookies. Cookies set at sign-in are not seen.' });

  // ---------- CORS and exposed files, a few at a time ----------
  const cors = await mapLimit(['/', '/api'], 2, async (p) => ({ p, a: await ask(new URL(p, origin), 'GET', { Origin: EVIL }).catch(() => null) }));
  const open = cors.find(({ a }) => a?.headers['access-control-allow-origin'] === EVIL);
  const star = cors.find(({ a }) => a?.headers['access-control-allow-origin'] === '*');
  const answered = cors.some(({ a }) => a);
  checks.push({ name: 'CORS', status: open ? 'fail' : answered ? 'pass' : 'skipped', detail: open ? `${open.p} accepts requests from any website.` : star ? `${star.p} is readable for every website, but without cookies.` : answered ? 'A foreign website is not accepted.' : 'No answer.' });
  if (open) {
    const credentials = open.a!.headers['access-control-allow-credentials'] === 'true';
    add({ title: 'Any website is accepted by the CORS settings', severity: credentials ? 'High' : 'Medium', cwe: 'CWE-942', confidence: credentials ? 96 : 88, explanation: `The server repeats whatever Origin it is sent, here ${EVIL}.${credentials ? ' It also allows cookies, so any website can read private data of a signed-in visitor.' : ''}`, recommendation: 'Compare the origin with a fixed list, and send the header only on a match.', example: "app.use(cors({ origin: ['https://app.example.com'], credentials: true }));" }, open.p);
  }
  await mapLimit(EXPOSED, 3, async (e) => {
    const url = new URL(e.path, origin);
    const name = `Exposed file ${e.path}`;
    try {
      const head = await ask(url, 'HEAD');
      // Some servers refuse HEAD, so only a clear "not there" ends the check.
      const answer = head.status === 404 || head.status === 410 || head.status === 403 || head.status === 401 ? head : await ask(url);
      const leaked = answer.status === 200 && e.found(answer.body, String(answer.headers['content-type'] ?? ''));
      checks.push({ name, status: leaked ? 'fail' : 'pass', detail: leaked ? 'Anyone can open it.' : `Not available (${answer.status}).` });
      if (leaked) add(e.meta, url);
    } catch {
      if (signal.aborted) throw new Error('aborted');
      checks.push({ name, status: 'skipped', detail: 'No answer.' });
    }
  });
  const order = (c: LiveCheck) => EXPOSED.findIndex((e) => c.name.endsWith(` ${e.path}`));
  checks.sort((a, b) => order(a) - order(b));

  const failed = checks.filter((c) => c.status === 'fail').length;
  return {
    report: { target: target.href.slice(0, 300), checkedAt: new Date().toISOString(), requests, checks }, findings,
    status: { id: 'live', label: 'Live app check', state: checks.some((c) => c.name.startsWith('Exposed') && c.status === 'skipped') ? 'partial' : 'ok', message: `${findings.length} results from ${requests} harmless requests to ${origin}. ${failed} of ${checks.length} checks failed.` },
  };
}
