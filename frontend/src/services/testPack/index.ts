import type { FullScan } from '../../types';
import { api } from '../api';
import { download, fileSafe } from '../format';
import { buildApiTests } from './apiTests';
import { buildE2eTests } from './e2eTests';
import { buildPostman } from './postman';
import { apiRoutes } from './shared';
import { buildWorkflow } from './ciWorkflow';

const XLSX = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
export const PACK = [
  { name: 'uat-test-cases.xlsx', type: XLSX, title: 'UAT test cases', about: 'For manual testers, grouped by module. Each case has steps, an expected result and a status to fill in.' },
  { name: 'load-test.k6.js', type: 'text/javascript', title: 'k6 load test', about: 'Every read and write route, grouped by module, with limits per module. Writes stay off until you add -e ALLOW_WRITES=1.' },
  { name: 'api-tests.spec.ts', type: 'text/plain', title: 'API tests', about: 'Vitest or Jest. Success, 400, 401, 403 and 404 for every route, by module.' },
  { name: 'e2e-tests.spec.ts', type: 'text/plain', title: 'Browser tests', about: 'Playwright. Pages, forms, sign-in and a phone-sized screen.' },
  { name: 'postman-collection.json', type: 'application/json', title: 'Postman collection', about: 'Import into Postman. One folder per module, example payloads and token variables included.' },
  { name: 'openapi.yaml', type: 'application/yaml', title: 'OpenAPI 3.1 description', about: 'Every API route with parameters, body and response fields, and sign-in. Field types are guessed from names.' },
  { name: 'codesentinel-fixes.patch', type: 'text/x-patch', title: 'Safe fixes', about: 'Mechanical fixes only, such as security headers, cookie flags and .gitignore entries. Read it, then run git apply.' },
  { name: 'codesentinel.yml', type: 'application/yaml', title: 'GitHub Actions check', about: 'Goes in .github/workflows. Fails a pull request that adds critical or high findings. The first lines explain the setup.' },
  { name: 'codesentinel.sarif', type: 'application/sarif+json', title: 'SARIF 2.1.0 results', about: 'For GitHub code scanning, or the SARIF Viewer extension of VS Code.' },
] as const;
export type PackFile = (typeof PACK)[number]['name'];

/** Why a file cannot be made from this scan, or null. */
export function missingReason({ details: d }: FullScan, name: PackFile): string | null {
  if (name !== 'codesentinel-fixes.patch' || d.patch) return null;
  return d.shortened ? 'Kept only in the browser that ran the scan, because it contains source code.' : 'Not in this scan: nothing could be fixed safely without a person, or the scan is older than this feature.';
}

export async function buildPackFile(scan: FullScan, name: PackFile): Promise<string | ArrayBuffer> {
  switch (name) {
    case 'uat-test-cases.xlsx': return (await import('../excelExport')).uatWorkbook(scan);
    case 'load-test.k6.js': return (await api.loadScript({ config: { targetUrl: 'http://localhost:3000', vus: 20, durationSec: 60, rampUpSec: 15 }, endpoints: apiRoutes(scan.details.endpoints), useAi: false, includeWrites: true, gateWrites: true })).script;
    case 'api-tests.spec.ts': return buildApiTests(scan);
    case 'e2e-tests.spec.ts': return buildE2eTests(scan);
    case 'postman-collection.json': return JSON.stringify(buildPostman(scan), null, 2);
    case 'openapi.yaml': return (await import('../openapi')).buildOpenApi(scan);
    case 'codesentinel-fixes.patch': return scan.details.patch ?? '';
    case 'codesentinel.yml': return buildWorkflow(scan);
    case 'codesentinel.sarif': return (await import('../sarif')).sarifText(scan);
  }
}

export async function downloadPackFile(scan: FullScan, name: PackFile): Promise<void> {
  download(await buildPackFile(scan, name), name, PACK.find((p) => p.name === name)!.type);
}

export async function downloadPack(scan: FullScan): Promise<void> {
  const files = PACK.filter((p) => !missingReason(scan, p.name));
  const [{ default: JSZip }, ...contents] = await Promise.all([import('jszip'), ...files.map((p) => buildPackFile(scan, p.name))]);
  const zip = new JSZip();
  files.forEach((p, i) => zip.file(p.name === 'codesentinel.yml' ? '.github/workflows/codesentinel.yml' : p.name, contents[i]!));
  download(await zip.generateAsync({ type: 'arraybuffer', compression: 'DEFLATE' }), `${fileSafe(scan.summary.projectName)}-test-pack.zip`, 'application/zip');
}
