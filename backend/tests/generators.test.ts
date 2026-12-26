import { describe, expect, it } from 'vitest';
import { defaultSteps, renderK6Script } from '../src/services/k6Generator.js';
import { extractForms, extractRoutes, toEndpoint } from '../src/services/routeExtractor.js';
import { combineUat, MAX_CASES, templateUat } from '../src/services/uatGenerator.js';
import { UAT_TYPES } from '../src/types.js';
import { routeModule } from '../src/services/modules.js';
import { fullStack } from './fixtures/fullStack.js';
import { plantedApp } from './fixtures/plantedApp.js';

const endpoints = extractRoutes(plantedApp).map(toEndpoint);
const forms = extractForms(plantedApp);
/** Runs the settings part of a script the way k6 would, without its modules. */
const k6Options = (script: string, env: object): unknown =>
  new Function('__ENV', `${script.slice(script.indexOf('const BASE_URL'), script.indexOf('function pickStep')).replace('export const', 'const')}; return options;`)(env);

describe('rule-based UAT', () => {
  const cases = templateUat(endpoints, forms);
  it('covers every test type with complete, uniquely numbered cases', () => {
    expect(new Set(cases.map((c) => c.type))).toEqual(new Set(UAT_TYPES));
    expect(new Set(cases.map((c) => c.id)).size).toBe(cases.length);
    for (const c of cases) {
      expect(c.steps.length).toBeGreaterThan(0);
      for (const text of [c.module, c.scenario, c.preconditions, c.expectedResult, ...c.steps]) expect(text).toMatch(/\S/);
      expect(JSON.stringify(c)).not.toMatch(/undefined|\$\{|\[object/);
    }
  });
  it('writes sign-in, field, admin and page cases from the code', () => {
    const text = cases.map((c) => `${c.scenario} | ${c.steps.join(' ')}`).join('\n');
    expect(text).toContain('Sign in with a wrong password');
    expect(text).toContain('Regular users are refused (DELETE /api/admin/products/:id)');
    expect(text).toContain('Page /orders/:id needs sign-in');
    expect(text).toContain('Enter quantity = -1 and submit');
    expect(text).toContain('Fill in everything except address');
  });
  it('gives every feature all kinds of test, in one block per module', () => {
    const shop = extractRoutes(fullStack).map((r) => ({ ...toEndpoint(r), module: routeModule(r.path, r.method) }));
    const list = templateUat(shop, extractForms(fullStack));
    for (const name of ['Auth', 'Orders', 'Admin']) {
      const types = new Set(list.filter((c) => c.module === name).map((c) => c.type));
      expect([name, ...['Happy Path', 'Negative', 'Boundary/Edge', 'Role/Auth', 'Concurrency', 'Session Expiry'].filter((t) => !types.has(t as never))]).toEqual([name]);
    }
    const blocks = list.map((c) => c.module).filter((m, i, all) => m !== all[i - 1]);
    expect(new Set(blocks).size).toBe(blocks.length);
  });
  it('adds rule-based cases where the AI left a gap', () => {
    const rules = templateUat([{ method: 'POST', path: '/api/orders', file: 'a', line: 1, authHint: true }], []);
    const ai = { ...rules.find((c) => c.type === 'Happy Path')!, module: 'order management', scenario: 'From the AI' };
    const all = combineUat([ai], rules);
    expect(all[0]).toMatchObject({ id: 'UAT_001', module: 'Orders', scenario: 'From the AI' });
    expect(all.filter((c) => c.type === 'Happy Path')).toHaveLength(1);
    expect(new Set(all.map((c) => c.type)).size).toBe(7);
  });
  it('narrows to the focus, or builds cases from it', () => {
    expect(new Set(templateUat(endpoints, forms, 'orders').map((c) => c.module))).toEqual(new Set(['Orders']));
    const free = templateUat([], [], 'Refund approvals');
    expect(free).toHaveLength(7);
    expect(free[0]!.scenario).toContain('Refund approvals');
    expect(templateUat([], [])).toEqual([]);
  });
  it('stays within the storage limit, and shares it between modules', () => {
    const many = Array.from({ length: 200 }, (_, i) => ({ method: 'POST', path: `/thing${i}/:id`, file: 'a', line: 1, authHint: true }));
    const big = templateUat(many, []);
    expect(big).toHaveLength(MAX_CASES);
    expect(new Set(big.map((c) => c.module)).size).toBe(200);
    expect(big.filter((c) => c.priority === 'High').length).toBeGreaterThan(MAX_CASES / 2);
  });
});

describe('rule-based load plan', () => {
  it('adds writes with bodies only when asked, and never pages', () => {
    expect(defaultSteps(endpoints).every((s) => s.method === 'GET')).toBe(true);
    const steps = defaultSteps(endpoints, true);
    expect(steps.map((s) => s.name)).toEqual(expect.arrayContaining(['POST /api/login', 'DELETE /api/admin/products/:id']));
    expect(steps.some((s) => (s.method as string) === 'PAGE')).toBe(false);
    expect(JSON.parse(steps.find((s) => s.name === 'POST /api/login')!.body!)).toEqual({ email: 'loadtest@example.com', password: 'LoadTest-Passw0rd' });
    expect(steps.find((s) => s.name === 'POST /api/orders')).toMatchObject({ requiresAuth: true, weight: 2 });
  });
  it('lets users, duration and ramp-up change at run time', () => {
    const script = renderK6Script({ targetUrl: 'http://localhost:1', vus: 7, durationSec: 40, rampUpSec: 10 }, defaultSteps(endpoints));
    const options = (env: object, code = script) => k6Options(code, env) as { scenarios: Record<string, { stages: unknown[]; exec: string }>; thresholds: Record<string, string[]> };
    expect(options({}).scenarios.all_requests!.stages).toEqual([{ duration: '10s', target: 7 }, { duration: '30s', target: 7 }, { duration: '5s', target: 0 }]);
    expect(options({ VUS: '3', DURATION: '20', RAMP_UP: '0' }).scenarios.all_requests!.stages).toEqual([{ duration: '20s', target: 3 }, { duration: '5s', target: 0 }]);
  });
  it('separates reads from writes, with writes off until they are allowed', () => {
    const cfg = { targetUrl: 'http://localhost:1', vus: 10, durationSec: 40, rampUpSec: 10 };
    const gated = renderK6Script(cfg, defaultSteps(endpoints, true), true);
    const names = (code: string, env: object) => Object.keys((k6Options(code, env) as { scenarios: object }).scenarios);
    expect(names(gated, {})).toEqual(['all_requests']);
    expect(names(gated, { ALLOW_WRITES: '1' })).toEqual(['read_data', 'write_data']);
    expect(names(renderK6Script(cfg, defaultSteps(endpoints, true)), {})).toEqual(['read_data', 'write_data']);
    const both = (k6Options(gated, { ALLOW_WRITES: '1' }) as { scenarios: Record<string, { stages: { target: number }[] }>; thresholds: object });
    expect(both.scenarios.read_data!.stages[0]!.target + both.scenarios.write_data!.stages[0]!.target).toBe(10);
    expect(Object.keys(both.thresholds)).toEqual(expect.arrayContaining(['http_req_failed', 'http_req_duration', 'http_req_duration{module:orders}']));
  });
  it('covers every endpoint of a large project', () => {
    const many = Array.from({ length: 120 }, (_, i) => ({ method: i % 2 ? 'GET' : 'POST', path: `/api/t${i}`, file: 'a', line: 1, authHint: true }));
    expect(defaultSteps(many, true)).toHaveLength(120);
  });
});
