import { spawn } from 'node:child_process';

export interface ExecResult {
  code: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
}

/** Child tools get only what they need; API keys never reach them. */
export function childEnv(): NodeJS.ProcessEnv {
  const keep = ['PATH', 'Path', 'PATHEXT', 'SystemRoot', 'SYSTEMROOT', 'windir', 'COMSPEC', 'TEMP', 'TMP', 'TMPDIR',
    'HOME', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'ProgramData', 'LANG',
    'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'NODE_EXTRA_CA_CERTS', 'SSL_CERT_FILE'];
  const env: NodeJS.ProcessEnv = { PYTHONUTF8: '1' };
  for (const key of keep) if (process.env[key] !== undefined) env[key] = process.env[key];
  return env;
}

/** Run a binary without a shell, with a time limit and an output cap. */
export function run(
  file: string,
  args: string[],
  opts: { cwd?: string; timeoutMs: number; maxOutput?: number; signal?: AbortSignal },
): Promise<ExecResult> {
  const cap = opts.maxOutput ?? 30 * 1024 * 1024;
  return new Promise((resolve, reject) => {
    const child = spawn(file, args, {
      cwd: opts.cwd, env: childEnv(), shell: false, windowsHide: true, signal: opts.signal,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    let size = 0;
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL'); }, opts.timeoutMs);
    const collect = (into: Buffer[]) => (data: Buffer) => {
      size += data.length;
      if (size > cap) child.kill('SIGKILL');
      else into.push(data);
    };
    child.stdout.on('data', collect(out));
    child.stderr.on('data', collect(err));
    child.on('error', (e) => { clearTimeout(timer); reject(e); });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (size > cap) return reject(new Error('Tool output exceeded the limit'));
      resolve({ code, stdout: Buffer.concat(out).toString('utf8'), stderr: Buffer.concat(err).toString('utf8'), timedOut });
    });
  });
}

const versions = new Map<string, { at: number; value: Promise<string | null> }>();

/** Version string when the binary is on PATH, else null. Cached for a minute. */
export function toolVersion(bin: string, args: string[]): Promise<string | null> {
  const hit = versions.get(bin);
  if (hit && Date.now() - hit.at < 60_000) return hit.value;
  const value = run(bin, args, { timeoutMs: 15_000, maxOutput: 100_000 })
    .then((r) => (r.code === 0 ? (r.stdout || r.stderr).trim().split('\n')[0] ?? '' : null))
    .catch(() => null);
  versions.set(bin, { at: Date.now(), value });
  return value;
}
export const semgrepVersion = () => toolVersion('semgrep', ['--version']);
export const gitleaksVersion = () => toolVersion('gitleaks', ['version']);
export const k6Version = () => toolVersion('k6', ['version']);
