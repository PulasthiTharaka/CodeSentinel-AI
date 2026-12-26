import type { Endpoint, FormInfo, Health, JobState, Phase, SkippedGroup, LoadRunResult, LoadStep, LoadTestConfig, ScanResult, UatCase, EngineStatus, Finding, LiveReport } from '../types';
import { firebaseEnabled } from './firebaseConfig';

const BASE = ((import.meta.env.VITE_API_URL as string | undefined) ?? '').replace(/\/+$/, '');

export class ApiError extends Error {
  constructor(message: string, readonly status: number, readonly code: string) {
    super(message);
  }
}

async function authHeader(): Promise<Record<string, string>> {
  if (!firebaseEnabled) return {};
  const { auth } = await import('./firebase');
  const token = await auth.currentUser?.getIdToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

async function request<T>(path: string, init: { method?: string; json?: unknown; form?: FormData; signal?: AbortSignal } = {}): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${BASE}/api${path}`, {
      method: init.method ?? 'GET',
      signal: init.signal,
      headers: { ...(await authHeader()), ...(init.json !== undefined ? { 'Content-Type': 'application/json' } : {}) },
      body: init.form ?? (init.json !== undefined ? JSON.stringify(init.json) : undefined),
    });
  } catch (err) {
    if ((err as Error).name === 'AbortError') throw err;
    throw new ApiError('The scanning server cannot be reached. Check that the backend is running.', 0, 'offline');
  }
  if (res.status === 204) return undefined as T;
  const body = (await res.json().catch(() => null)) as { error?: { message: string; code: string } } | null;
  // The dev proxy answers with a bare 5xx when the backend is down.
  if (!res.ok) throw new ApiError(body?.error?.message ?? 'The scanning server did not respond. Check that the backend is running.', res.status, body?.error?.code ?? 'offline');
  return body as T;
}

export interface ScanStatus {
  scanId: string;
  state: JobState;
  phase: Phase;
  stage: string;
  detail: string;
  progress: number;
  /** False when this scan runs without an AI audit. */
  ai: boolean;
  error: string | null;
  result: ScanResult | null;
}
export interface ScanOptions { projectName: string; useAi: boolean; generateUat: boolean; liveUrl?: string; liveAuthorized?: boolean }
export interface LiveResult { report: LiveReport; status: EngineStatus; findings: Finding[] }

export const api = {
  health: (signal?: AbortSignal) => request<Health>('/health', { signal }),
  /** `skipped` marks a folder that was packed in the browser, and says what was left out. */
  scanZip(file: File, o: ScanOptions, skipped?: SkippedGroup[]) {
    const form = new FormData();
    // Fields go first so the server has them when the file part arrives.
    form.set('projectName', o.projectName);
    form.set('useAi', String(o.useAi));
    form.set('generateUat', String(o.generateUat));
    if (o.liveUrl) {
      form.set('liveUrl', o.liveUrl);
      form.set('liveAuthorized', String(o.liveAuthorized ?? false));
    }
    if (skipped) {
      form.set('sourceType', 'folder');
      form.set('skipped', JSON.stringify(skipped));
    }
    form.set('file', file);
    return request<{ scanId: string }>('/scans/zip', { method: 'POST', form });
  },
  scanLocal: (path: string, o: ScanOptions) => request<{ scanId: string }>('/scans/local', { method: 'POST', json: { path, ...o } }),
  scanGithub: (repoUrl: string, o: ScanOptions) => request<{ scanId: string }>('/scans/github', { method: 'POST', json: { repoUrl, ...o } }),
  scanSnippet: (code: string, filename: string, o: ScanOptions) => request<{ scanId: string }>('/scans/snippet', { method: 'POST', json: { code, filename, ...o } }),
  scanStatus: (id: string, signal?: AbortSignal) => request<ScanStatus>(`/scans/${encodeURIComponent(id)}`, { signal }),
  cancelScan: (id: string) => request<void>(`/scans/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  liveCheck: (url: string, authorized: boolean) => request<LiveResult>('/live/check', { method: 'POST', json: { url, authorized } }),
  generateUat: (body: { projectName: string; endpoints: Endpoint[]; forms: FormInfo[]; focus?: string; useAi: boolean }) =>
    request<{ cases: UatCase[]; generatedBy: string | null }>('/uat/generate', { method: 'POST', json: body }),
  loadScript: (body: { config: LoadTestConfig; endpoints: Endpoint[]; useAi: boolean; includeWrites: boolean; gateWrites?: boolean }) =>
    request<{ script: string; steps: LoadStep[]; generatedBy: string | null; note: string | null }>('/loadtest/script', { method: 'POST', json: body }),
  runLoadTest: (body: { config: LoadTestConfig; steps: LoadStep[] }, signal: AbortSignal) =>
    request<LoadRunResult>('/loadtest/run', { method: 'POST', json: body, signal }),
};
