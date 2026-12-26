import { Router } from 'express';
import { z } from 'zod';
import { config } from '../config.js';
import { generationLimiter } from '../middleware/limits.js';
import { AiError, aiStatus } from '../services/aiProvider.js';
import { defaultSteps, LoadStepSchema, MAX_STEPS, planSteps, renderK6Script } from '../services/k6Generator.js';
import { runLoadTest } from '../services/k6Runner.js';
import { EndpointSchema, MAX_ENDPOINTS } from './schemas.js';

export const loadtestRoutes = Router();

const ConfigSchema = z.object({
  targetUrl: z.url({ protocol: /^https?$/ }).max(500),
  vus: z.number().int().min(1).max(10_000),
  durationSec: z.number().int().min(5).max(7200),
  rampUpSec: z.number().int().min(0).max(3600),
}).refine((c) => c.rampUpSec < c.durationSec, { message: 'Ramp-up must be shorter than the duration.', path: ['rampUpSec'] });

const ScriptBody = z.object({ config: ConfigSchema, endpoints: z.array(EndpointSchema).max(MAX_ENDPOINTS), useAi: z.boolean().default(false), includeWrites: z.boolean().default(false),
  /** Leave writes switched off in the script until it is run with ALLOW_WRITES=1. */
  gateWrites: z.boolean().default(false) });
// The runner takes structured steps, never script text: a k6 script can read files on this host.
const RunBody = z.object({ config: ConfigSchema, steps: z.array(LoadStepSchema).min(1).max(MAX_STEPS) });

loadtestRoutes.post('/script', generationLimiter, async (req, res) => {
  const body = ScriptBody.parse(req.body);
  const ai = aiStatus();
  let steps = defaultSteps(body.endpoints, body.includeWrites);
  let generatedBy: string | null = null;
  let note: string | null = null;
  if (body.useAi && ai.ready && body.endpoints.length) {
    try {
      steps = await planSteps(body.endpoints, body.includeWrites);
      generatedBy = ai.label;
    } catch (err) {
      if (!(err instanceof AiError)) throw err;
      note = `${err.message}. The rule-based plan was used instead.`;
    }
  }
  if (!generatedBy && steps.some((s) => s.method !== 'GET')) {
    note = [note, 'Request bodies hold made-up values based on field names. Edit them to match your data before running.'].filter(Boolean).join(' ');
  }
  res.json({ script: renderK6Script(body.config, steps, body.gateWrites), steps, generatedBy, note });
});

loadtestRoutes.post('/run', generationLimiter, async (req, res) => {
  const body = RunBody.parse(req.body);
  const abort = new AbortController();
  res.on('close', () => { if (!res.writableEnded) abort.abort(); });
  req.setTimeout((config.k6MaxDurationSec + 120) * 1000);
  res.json(await runLoadTest(body.config, body.steps, abort.signal));
});
