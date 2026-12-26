import { randomUUID } from 'node:crypto';
import { createReadStream } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { createInterface } from 'node:readline';
import type { Readable } from 'node:stream';
import { config } from '../config.js';
import type { LoadRunResult, LoadStep, LoadTestConfig } from '../types.js';
import { createScanDir, removeScanDir } from '../utils/cleanup.js';
import { HttpError } from '../utils/errors.js';
import { k6Version, run } from '../utils/exec.js';
import { renderK6Script } from './k6Generator.js';

export function assertRunnableTarget(targetUrl: string): void {
  const { hostname } = new URL(targetUrl);
  if (!config.k6AllowedHosts.includes(hostname)) {
    throw new HttpError(403, `This server may only load test: ${config.k6AllowedHosts.join(', ')}. Add the host to K6_ALLOWED_HOSTS if you own it.`, 'host_not_allowed');
  }
}

const percentile = (sorted: number[], p: number): number =>
  sorted.length ? sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)]! : 0;
const round = (n: number, d = 1) => Number(n.toFixed(d));

/** Aggregate k6's CSV output into per-second buckets and totals. */
export async function parseK6Csv(input: Readable): Promise<LoadRunResult> {
  const buckets = new Map<number, { durations: number[]; failed: number }>();
  let columns: { metric: number; time: number; value: number } | null = null;
  for await (const line of createInterface({ input, crlfDelay: Infinity })) {
    const cells = line.split(',');
    if (!columns) {
      columns = { metric: cells.indexOf('metric_name'), time: cells.indexOf('timestamp'), value: cells.indexOf('metric_value') };
      if (Object.values(columns).includes(-1)) throw new Error('Unexpected k6 CSV header');
      continue;
    }
    const metric = cells[columns.metric];
    if (metric !== 'http_req_duration' && metric !== 'http_req_failed') continue;
    const t = Number(cells[columns.time]);
    const value = Number(cells[columns.value]);
    if (!Number.isFinite(t) || !Number.isFinite(value)) continue;
    const bucket = buckets.get(t) ?? { durations: [], failed: 0 };
    if (metric === 'http_req_duration') bucket.durations.push(value);
    else bucket.failed += value;
    buckets.set(t, bucket);
  }
  const times = [...buckets.keys()].sort((a, b) => a - b);
  const start = times[0] ?? 0;
  const seconds = times.length ? times[times.length - 1]! - start + 1 : 1;
  const timeline = times.map((t) => {
    const { durations, failed } = buckets.get(t)!;
    durations.sort((a, b) => a - b);
    return { t: t - start, p95: round(percentile(durations, 95)), p99: round(percentile(durations, 99)), rps: durations.length, errorRate: durations.length ? round((failed / durations.length) * 100, 2) : 0 };
  });
  const all = [...buckets.values()].flatMap((b) => b.durations).sort((a, b) => a - b);
  const failed = [...buckets.values()].reduce((n, b) => n + b.failed, 0);
  return {
    summary: {
      p95: round(percentile(all, 95)), p99: round(percentile(all, 99)), max: round(all[all.length - 1] ?? 0),
      avg: round(all.reduce((n, d) => n + d, 0) / (all.length || 1)),
      requests: all.length, rps: round(all.length / seconds), errorRate: all.length ? round((failed / all.length) * 100, 2) : 0,
    },
    timeline,
  };
}

let running = false;

export async function runLoadTest(cfg: LoadTestConfig, steps: LoadStep[], signal: AbortSignal): Promise<LoadRunResult> {
  if (!config.k6RunnerEnabled) throw new HttpError(403, 'The local runner is off. Set K6_RUNNER_ENABLED=true in backend/.env to use it.', 'runner_disabled');
  if ((await k6Version()) === null) throw new HttpError(501, 'k6 is not installed on the server. Download the script and run it yourself.', 'k6_missing');
  assertRunnableTarget(cfg.targetUrl);
  if (cfg.vus > config.k6MaxVus || cfg.durationSec > config.k6MaxDurationSec) {
    throw new HttpError(400, `This server allows up to ${config.k6MaxVus} virtual users and ${config.k6MaxDurationSec} seconds.`, 'over_limit');
  }
  if (running) throw new HttpError(409, 'Another load test is running. Try again when it finishes.', 'runner_busy');
  running = true;
  const id = randomUUID();
  try {
    const dir = await createScanDir(id);
    const csv = path.join(dir, 'out.csv');
    await fs.writeFile(path.join(dir, 'load-test.js'), renderK6Script(cfg, steps));
    const res = await run('k6', ['run', '--quiet', '--no-usage-report', '--out', `csv=${csv}`, 'load-test.js'],
      { cwd: dir, timeoutMs: (cfg.durationSec + 90) * 1000, signal });
    // Exit code 99 means a threshold failed, which is still a valid result.
    if (res.code !== 0 && res.code !== 99) throw new HttpError(502, 'k6 could not complete the run.', 'k6_failed');
    return await parseK6Csv(createReadStream(csv));
  } finally {
    running = false;
    await removeScanDir(id).catch(() => undefined);
  }
}
