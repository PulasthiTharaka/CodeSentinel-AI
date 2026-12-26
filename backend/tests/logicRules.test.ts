import { describe, expect, it, vi } from 'vitest';
import { contrast, scanAccessibility } from '../src/services/a11yScanner.js';
import { checkHygiene } from '../src/services/hygiene.js';
import { confirmImports, undeclaredImports } from '../src/services/importChecker.js';
import { scanLogic } from '../src/services/logicRules.js';
import { extractRoutes } from '../src/services/routeExtractor.js';
import { scanStatic } from '../src/services/staticRules.js';
import { closing, maskStrings } from '../src/utils/sourceText.js';
import { plantedStore, safeStore, STORE_A11Y, STORE_BUGS } from './fixtures/plantedStore.js';

type Files = typeof plantedStore;
const audit = async (files: Files) => [...await scanStatic(files, extractRoutes(files)), ...undeclaredImports(files).map((u) => u.finding)];
const lineText = (files: Files, file: string, line: number) => files.find((f) => f.path === file)!.content.split('\n')[line - 1]!;

describe('AI-made mistakes', async () => {
  const found = await audit(plantedStore);
  it.each(STORE_BUGS)('%s: %s → %s', (file, text, title) => {
    const hits = found.filter((f) => f.file === file && f.title.includes(title));
    expect(hits.map((f) => lineText(plantedStore, file, f.line)).some((l) => l.includes(text))).toBe(true);
  });
  it('gives every finding an explanation, a remedy and no copied code', () => {
    for (const f of found) {
      expect(f.explanation.length).toBeGreaterThan(30);
      expect(f.recommendation.length).toBeGreaterThan(10);
      expect(JSON.stringify({ ...f, fix: null })).not.toMatch(/out\.png\.|sendReminders|undefined/);
    }
  });
  it('stays quiet when the same features are done properly', async () => {
    expect((await audit(safeStore)).map((f) => `${f.file}:${f.line} ${f.title}`)).toEqual([]);
  });
});

describe('single checks', () => {
  const titles = (content: string, path = 'a.jsx') => scanLogic({ path, content }).map((f) => f.title);
  it.each([
    ['for await over a stream', 'for await (const c of stream) { total += c; }'],
    ['retry loop', 'for (let attempt = 0; attempt < 3; attempt++) { await fetch(url); }'],
    ['returned promise', 'const f = () => { return load().then(show); };'],
    ['awaited promise', 'async function f() { await load().then(show); }'],
    ['two-argument then', 'load().then(show, fail);'],
    ['arrow result', 'const f = () => load().then(show);'],
    ['handled after finally', 'load().then(show).finally(stop).catch(fail);'],
    ['spread key', 'const x = a.map((p) => <Row {...p} />);'],
    ['non-JSX map', 'const x = a.map((p, i) => p < 3 ? i : 0);'],
    ['writes in separate branches', 'async function f() { if (a) { await db.x.update(1); } else { await db.y.create(2); } }'],
  ])('accepts %s', (_name, code) => { expect(titles(code)).toEqual([]); });
  it.each([
    ['fragment without key', 'const x = a.map((p) => <><b/></>);', 'List items have no key'],
    ['block body', 'const x = a.map((p) => {\n const y = 1;\n return (\n <li>{y}</li>);\n});', 'List items have no key'],
    ['template index key', 'const x = a.map((p, i) => <li key={`row-${i}`} />);', 'List position used as key'],
    ['query in map', 'await Promise.all(ids.map(async (id) => { out.push(await User.findById(id)); }));', 'Query inside a loop'],
    ['SQL writes', 'async function f() {\n await pool.query("UPDATE a SET b = 1");\n await pool.query("INSERT INTO c VALUES (1)");\n}', 'Related writes are not in one transaction'],
    ['fetch with no handler', 'fetch("/a").then((r) => r.json()).then(setData);', 'Promise failure is not handled'],
  ])('reports %s', (_name, code, title) => { expect(titles(code)).toContain(title); });
  it('checks PHP and Python uploads', () => {
    expect(titles("<?php move_uploaded_file($_FILES['a']['tmp_name'], $to);", 'a.php')).toEqual(['Uploaded files are not checked by type']);
    expect(titles("f.save(os.path.join(DIR, f.filename))", 'a.py')).toEqual(['Uploaded files are not checked by type']);
  });
  it('leaves async errors to Express 5', async () => {
    const files = [{ path: 'package.json', content: '{"dependencies":{"express":"^5.1.0"}}' }, { path: 'a.js', content: "router.get('/x', async (req, res) => { res.json(await load()); });" }];
    expect((await audit(files)).map((f) => f.title).join()).not.toContain('Errors are not handled');
  });
  it('blanks strings, templates and regular expressions without moving code', () => {
    const src = "const a = `x ${ {b: `}`} } y`; const r = /[{\"]/; <p>don't</p>; f(')');";
    const bare = maskStrings(src);
    expect(bare).toHaveLength(src.length);
    expect(closing(bare, bare.lastIndexOf('('))).toBe(src.length - 2);
    expect(bare).toContain("don't</p>");
    expect(bare).not.toMatch(/[{}]/);
  });
});

describe('imports', () => {
  it('separates invented packages from forgotten ones', async () => {
    const list = undeclaredImports(plantedStore);
    expect(list.map((u) => u.name)).toEqual(['express-magic-validator-pro']);
    const check = vi.fn(async () => false);
    expect((await confirmImports(list, check))[0]).toMatchObject({ severity: 'Critical', source: 'registry-check' });
    expect((await confirmImports(list, async () => null))[0]).toMatchObject({ severity: 'High', source: 'patterns' });
  });
  it('needs a package.json to judge', () => { expect(undeclaredImports(plantedStore.filter((f) => f.path !== 'package.json'))).toEqual([]); });
});

describe('accessibility', async () => {
  const report = await scanAccessibility(plantedStore);
  it.each(STORE_A11Y)('%s: %s → %s', (file, text, rule) => {
    expect(report.issues.filter((i) => i.file === file && i.rule.startsWith(rule)).map((i) => lineText(plantedStore, file, i.line)).some((l) => l.includes(text))).toBe(true);
  });
  it('finds nothing else, and nothing in accessible code', async () => {
    expect(report.totalIssues).toBe(STORE_A11Y.length);
    const safe = await scanAccessibility(safeStore);
    expect(safe.issues).toEqual([]);
    expect(safe.elementsChecked).toBeGreaterThan(10);
  });
  it('checks whole HTML pages', async () => {
    const { issues } = await scanAccessibility([{ path: 'index.html', content: '<html><head></head><body><iframe src="x"></iframe><p style="color:#999;background:#fff">x</p><!-- <img src=x> --></body></html>' }]);
    expect(issues.map((i) => i.rule).sort()).toEqual(['Embedded frame has no title', 'Page has no mobile viewport', 'Page language is not set', 'Text contrast is too low']);
  });
  it('calculates contrast like WCAG', () => {
    expect(contrast('#000', '#ffffff')).toBeCloseTo(21, 1);
    expect(contrast('#777777', '#fff')).toBeCloseTo(4.48, 1);
  });
});

describe('hygiene', () => {
  const run = (files: Files, wholeProject = true) => checkHygiene(files, { wholeProject });
  it('reports configuration problems', async () => {
    const { issues, metrics } = await run(plantedStore);
    expect(issues.map((i) => i.rule)).toEqual(expect.arrayContaining(['.gitignore does not list .env', 'Source maps are published', 'Unused export']));
    expect(metrics).toMatchObject({ testFiles: 0, testCommand: false });
  });
  it('is content with a tidy project', async () => {
    const { issues, metrics } = await run(safeStore);
    expect(issues.filter((i) => i.rule !== 'Unused export')).toEqual([]);
    expect(metrics).toMatchObject({ testFiles: 1, testCommand: true, duplicateBlocks: 0 });
  });
  it('finds copies, long files and deep nesting', async () => {
    const block = Array.from({ length: 12 }, (_, i) => `  const value${i} = calculateSomething(input, ${i});`).join('\n');
    const deep = `function a() { if (b) { for (const c of d) { e.forEach((f) => { if (g) { while (h) { i(); } } }); } } }`;
    const { issues, metrics } = await run([{ path: 'a.js', content: `function one() {\n${block}\n}` }, { path: 'b.js', content: `function two() {\n${block}\n}` }, { path: 'c.js', content: deep }, { path: 'd.js', content: 'x();\n'.repeat(600) }]);
    expect(metrics).toMatchObject({ duplicateBlocks: 1, deeplyNestedFiles: 1, oversizedFiles: 1 });
    expect(issues.find((i) => i.rule === 'Copied code')).toMatchObject({ file: 'b.js', line: 2, detail: 'At least 8 lines match a.js:2.' });
    expect(issues.find((i) => i.rule === 'Deeply nested code')!.detail).toContain('6 levels');
  });
  it('does not ask a snippet for project files', async () => {
    expect((await run([{ path: 'a.js', content: 'export const x = 1;' }], false)).issues).toEqual([]);
  });
});

it('stays fast on large and hostile files', async () => {
  const started = Date.now();
  for (const unit of ['useEffect(', '.map((a) => <', 'async (', '.then(', 'for (', '`${', '<div ', '<img {', "import { a } from 'b'\n", 'a(b).then(c)\n', '{', 'multer(', 'const { a } = req.body; fetch(a);']) {
    const files = [{ path: 'package.json', content: '{}' }, { path: 'a.jsx', content: unit.repeat(Math.floor(150_000 / unit.length)) }];
    const t = Date.now();
    await audit(files); await scanAccessibility(files); await checkHygiene(files, { wholeProject: true });
    if (Date.now() - t > 1500) console.warn('slow', JSON.stringify(unit), Date.now() - t);
  }
  expect(Date.now() - started).toBeLessThan(15_000);
}, 40_000);
