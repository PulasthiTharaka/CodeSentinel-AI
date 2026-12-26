import JSZip from 'jszip';
import { expect, it } from 'vitest';
import { packFolder, planFolder, skipReason } from '../src/services/folderUpload';
// The server applies its own copy of the rules. This test fails when the two drift apart.
import { skipReason as serverRule } from '../../backend/src/services/fileFilter';

const picked = (path: string, content = 'x') => Object.defineProperty(new File([content], path.split('/').pop()!), 'webkitRelativePath', { value: path });

it('has the same rules as the server', () => {
  const dirs = ['src', 'node_modules', '.git', 'dist', 'build', 'bin', 'obj', 'vendor', '.next', '.nuxt', '.svelte-kit', 'out', 'coverage', '.cache', '.turbo', '.vercel', '.firebase', '.idea', '.vscode', '__pycache__', '.venv', 'venv', 'target', 'bower_components', '__MACOSX', '.gradle', '.dart_tool', 'Pods', '.terraform', '.yarn', 'binary', 'distance'];
  const extensions = 'ts tsx js jsx mjs cjs mts cts vue svelte astro html htm json yml yaml toml ini conf config xml properties env rules sql prisma graphql gql py rb php java kt kts go rs cs cshtml razor swift dart scala c h cpp hpp sh bash ps1 bat tf tfvars ejs hbs pug twig pem key txt md css scss less png jpg svg mp4 woff2 log exe dll pdf zip map min.js bundle.js d.ts lock'.split(' ');
  const names = ['.env', '.env.local', '.environment', 'Dockerfile', 'Makefile', '.gitignore', '.npmrc', '.semgrepignore', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'go.sum', 'README', 'tests.ts', 'jspx.jspx', 'a.hh', 'constructor'];
  for (const p of [...dirs.map((d) => `a/${d}/b.ts`), ...extensions.map((x) => `src/A.${x}`), ...names.map((n) => `src/${n}`)]) expect([p, skipReason(p)]).toEqual([p, serverRule(p)]);
});

it('leaves out everything but source before the upload, and counts it', async () => {
  const plan = planFolder([
    picked('MyApp/package.json', '{}'), picked('MyApp/backend/src/index.ts', 'server'), picked('MyApp/frontend/src/App.tsx', 'app'), picked('MyApp/firestore.rules', 'rules'),
    picked('MyApp/frontend/node_modules/react/index.js'), picked('MyApp/backend/node_modules/express/index.js'), picked('MyApp/.git/config'), picked('MyApp/dist/a.js'), picked('MyApp/backend/bin/a.cs'), picked('MyApp/backend/obj/a.cs'),
    picked('MyApp/frontend/public/logo.png'), picked('MyApp/video.mp4'), picked('MyApp/server.log'), picked('MyApp/tool.exe'), picked('MyApp/huge.json', 'x'.repeat(1024 * 1024 + 1)),
  ]);
  expect(plan.name).toBe('MyApp');
  expect(plan.keep.map((f) => f.path)).toEqual(['package.json', 'backend/src/index.ts', 'frontend/src/App.tsx', 'firestore.rules']);
  expect(plan.found).toBe(15);
  expect(plan.keep.length + plan.skipped.reduce((n, s) => n + s.files, 0)).toBe(15);
  expect(plan.skipped[0]).toEqual({ reason: 'node_modules folder', files: 2, folders: 0 });

  const steps: number[] = [];
  const { zip, skipped } = await packFolder(plan, (p) => steps.push(p));
  const inside = await JSZip.loadAsync(await zip.arrayBuffer());
  expect(Object.keys(inside.files)).toEqual(plan.keep.map((f) => f.path));
  expect(await inside.file('backend/src/index.ts')!.async('string')).toBe('server');
  expect(skipped).toEqual(plan.skipped);
  expect(steps.at(-1)).toBe(100);
});

it('scans a project whose own folder has an ignored name', () => {
  expect(planFolder([picked('build/src/a.ts')]).keep.map((f) => f.path)).toEqual(['src/a.ts']);
});

it('counts files that cannot be read', async () => {
  const locked = picked('App/a.ts');
  locked.arrayBuffer = () => Promise.reject(new Error('locked'));
  const { skipped } = await packFolder(planFolder([locked, picked('App/b.ts')]), () => undefined);
  expect(skipped).toEqual([{ reason: 'Files without permission', files: 1, folders: 0 }]);
});
