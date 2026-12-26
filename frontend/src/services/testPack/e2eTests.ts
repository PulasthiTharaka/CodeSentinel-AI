import type { Endpoint, FormInfo, FullScan } from '../../types';
import { byModule, groupName, literal, sampleValue } from './shared';

const HEAD = `// Browser tests made by CodeSentinel AI from the pages and forms found in the code.
//
// 1. Install once:  npm install -D @playwright/test   then   npx playwright install
// 2. Start your app, then run:  npx playwright test e2e-tests.spec.ts
//
// Settings are environment variables. Tests that need a missing one are skipped.
//   E2E_BASE_URL             where the app runs
//   E2E_EMAIL, E2E_PASSWORD  a test account
//   E2E_RECORD_ID            ID of a record that account may open
//   ALLOW_WRITES=1           also submit forms. Use a test database
import { expect, test, type Locator, type Page } from '@playwright/test';

const env = process.env;
const EMAIL = env.E2E_EMAIL ?? '';
const PASSWORD = env.E2E_PASSWORD ?? '';
const RECORD_ID = env.E2E_RECORD_ID ?? '';
const WRITES = env.ALLOW_WRITES === '1';
test.use({ baseURL: env.E2E_BASE_URL ?? 'http://localhost:5173' });

const at = (path: string) => path.replace(/:\\w+/g, encodeURIComponent(RECORD_ID));
const formWith = (page: Page, field: string) => page.locator('form').filter({ has: page.locator(\`[name="\${field}"]\`) }).first();
const submit = (form: Locator) => form.locator('button[type="submit"], input[type="submit"], button:not([type])').first().click();

/** Fills any kind of field: text, list, checkbox or number. */
async function fill(form: Locator, name: string, value: string): Promise<void> {
  const field = form.locator(\`[name="\${name}"]\`).first();
  const kind = await field.evaluate((el) => (el instanceof HTMLSelectElement ? 'select' : (el as HTMLInputElement).type));
  if (kind === 'select') await field.selectOption({ index: 1 });
  else if (kind === 'checkbox' || kind === 'radio') await field.check();
  else if (kind === 'number' && Number.isNaN(Number(value))) await field.fill('1');
  else if (kind !== 'file' && kind !== 'hidden') await field.fill(value);
}

/** True when the page tells the visitor that something is wrong. */
async function showsProblem(page: Page): Promise<boolean> {
  return (await page.locator('form :invalid, [aria-invalid="true"], [role="alert"]').count()) > 0;
}
`;

const LOGIN_PATH = /log-?in|sign-?in/i;
const baseName = (file: string) => file.split('/').pop()!.replace(/\.\w+$/, '');

/** The page that shows a form, or null when the code does not say. */
function pageOf(form: FormInfo, pages: Endpoint[]): string | null {
  const name = baseName(form.file);
  const short = name.replace(/(?:Page|Form|View|Screen)$/, '').toLowerCase();
  return (pages.find((p) => p.file === form.file && p.line === 1) ?? pages.find((p) => p.components?.includes(name))
    ?? pages.find((p) => short.length > 3 && p.path.toLowerCase().replace(/-/g, '').includes(short)))?.path ?? null;
}

const isLoginForm = (f: FormInfo) => f.fields.length <= 4 && f.fields.some((x) => /pass|pwd/i.test(x)) && !f.fields.some((x) => /confirm|repeat|name$/i.test(x) && !/^user_?name$/i.test(x));

export function buildE2eTests({ details: d }: FullScan): string {
  const pages = d.endpoints.filter((e) => e.method === 'PAGE');
  const shown: Pick<Endpoint, 'path' | 'authHint' | 'module'>[] = pages.length ? byModule(pages, groupName).flatMap(([, list]) => list) : [{ path: '/', authHint: false, module: 'Home' }];
  const loginForm = d.forms.find(isLoginForm);
  const loginPath = (loginForm && pageOf(loginForm, pages)) ?? pages.find((p) => LOGIN_PATH.test(p.path))?.path ?? (loginForm ? '/login' : null);
  const user = loginForm?.fields.find((f) => /mail|user|login/i.test(f)) ?? 'email';
  const pass = loginForm?.fields.find((f) => /pass|pwd/i.test(f)) ?? 'password';
  const canSignIn = loginForm !== undefined && loginPath !== null;
  const out: string[] = [HEAD];

  if (canSignIn) {
    out.push(`async function signIn(page: Page, email = EMAIL, password = PASSWORD): Promise<void> {
  await page.goto(${literal(loginPath)});
  const form = formWith(page, ${literal(pass)});
  await fill(form, ${literal(user)}, email);
  await fill(form, ${literal(pass)}, password);
  await submit(form);
}

test.describe('Sign in', () => {
  test('correct details open the app', async ({ page }) => {
    test.skip(!EMAIL || !PASSWORD, 'Set E2E_EMAIL and E2E_PASSWORD');
    await signIn(page);
    await expect(page.locator(${literal(`[name="${pass}"]`)})).toHaveCount(0);
    await page.reload();
    await expect(page.locator(${literal(`[name="${pass}"]`)})).toHaveCount(0);
  });

  test('a wrong password is refused with a message', async ({ page }) => {
    await signIn(page, 'nobody@example.com', 'wrong-password');
    await expect.poll(() => showsProblem(page)).toBe(true);
    await expect(page.locator(${literal(`[name="${pass}"]`)})).toBeVisible();
  });

  test('empty fields are refused', async ({ page }) => {
    await page.goto(${literal(loginPath)});
    await submit(formWith(page, ${literal(pass)}));
    await expect.poll(() => showsProblem(page)).toBe(true);
  });
});
`);
  }

  out.push(`const PAGES: { path: string; signIn: boolean; module: string }[] = [
${shown.map((p) => `  { path: ${literal(p.path)}, signIn: ${p.authHint}, module: ${literal(p.module ?? 'Pages')} },`).join('\n')}
];

for (const { path, signIn: secured, module } of PAGES) {
  test.describe(\`\${module}: page \${path}\`, () => {
    const open = async (page: Page) => {
      test.skip(path.includes(':') && !RECORD_ID, 'Set E2E_RECORD_ID');
      if (secured) {
${canSignIn ? `        test.skip(!EMAIL || !PASSWORD, 'Set E2E_EMAIL and E2E_PASSWORD');
        await signIn(page);
        await expect(page.locator(${literal(`[name="${pass}"]`)})).toHaveCount(0);` : "        test.skip(true, 'No sign-in form was detected. Add your own sign-in steps here');"}
      }
      return page.goto(at(path));
    };

    test('opens without errors', async ({ page }) => {
      const errors: string[] = [];
      page.on('pageerror', (err) => errors.push(err.message));
      const response = await open(page);
      expect(response?.status() ?? 200).toBeLessThan(400);
      await expect(page.locator('body')).toHaveText(/\\S/);
      expect(errors).toEqual([]);
    });

    test('fits a phone screen', async ({ page }) => {
      await page.setViewportSize({ width: 375, height: 812 });
      await open(page);
      const extra = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(extra, 'The page scrolls sideways').toBeLessThanOrEqual(1);
    });

    if (secured) {
      test('is closed to signed-out visitors', async ({ page }) => {
        const target = path.replace(/:\\w+/g, '1');
        const response = await page.goto(target);
        await expect.poll(async () => (response?.status() ?? 200) >= 400 || new URL(page.url()).pathname !== target || (await page.locator('input[type="password"]').count()) > 0).toBe(true);
      });
    }
  });
}
`);

  for (const form of byModule(d.forms.filter((f) => f !== loginForm && f.fields.length), (f) => f.module ?? 'Forms').flatMap(([, list]) => list)) {
    const path = pageOf(form, pages);
    const secured = pages.find((p) => p.path === path)?.authHint === true;
    const first = form.fields[0]!;
    const open = [
      ...(path ? [] : [`    test.fixme(true, 'Set the page that shows this form, then remove this line');`]),
      ...(path?.includes(':') ? ["    test.skip(!RECORD_ID, 'Set E2E_RECORD_ID');"] : []),
      ...(secured && canSignIn ? ["    test.skip(!EMAIL || !PASSWORD, 'Set E2E_EMAIL and E2E_PASSWORD');", '    await signIn(page);', `    await expect(page.locator(${literal(`[name="${pass}"]`)})).toHaveCount(0);`] : []),
      `    await page.goto(at(${literal(path ?? '/')}));`,
      `    const form = formWith(page, ${literal(first)});`,
    ].join('\n');
    out.push(`test.describe(${literal(`${form.module ?? 'Forms'}: Form in ${form.file}`)}, () => {
  test('refuses empty input', async ({ page }) => {
    test.skip(!WRITES, 'Set ALLOW_WRITES=1');
${open}
    await submit(form);
    await expect.poll(() => showsProblem(page)).toBe(true);
  });

  test('accepts valid input', async ({ page }) => {
    test.skip(!WRITES, 'Set ALLOW_WRITES=1');
${open}
${form.fields.map((f) => `    await fill(form, ${literal(f)}, ${literal(Array.isArray(sampleValue(f)) ? 'Sample text' : String(sampleValue(f)))});`).join('\n')}
    await submit(form);
    // Replace this with what a visitor sees after success, such as a confirmation.
    await expect.poll(() => showsProblem(page)).toBe(false);
  });
});
`);
  }
  return out.join('\n');
}
