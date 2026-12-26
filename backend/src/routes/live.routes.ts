import { Router } from 'express';
import { z } from 'zod';
import { generationLimiter } from '../middleware/limits.js';
import { assertLiveTarget, runLiveCheck } from '../services/liveCheck.js';
import { healthRank } from '../services/scoring.js';

export const liveRoutes = Router();

const Body = z.object({ url: z.string().min(1).max(500), authorized: z.boolean().default(false) });

/** Check a running site without a code scan. The page adds the results to a scan of the user's choice. */
liveRoutes.post('/check', generationLimiter, async (req, res) => {
  const body = Body.parse(req.body);
  const target = assertLiveTarget(body.url, body.authorized);
  const abort = new AbortController();
  res.on('close', () => { if (!res.writableEnded) abort.abort(); });
  const { report, findings, status } = await runLiveCheck(target, abort.signal);
  res.json({ report, status, findings: findings.sort(healthRank).map((f, i) => ({ ...f, id: `L_${String(i + 1).padStart(3, '0')}`, module: 'Live app' })) });
});
