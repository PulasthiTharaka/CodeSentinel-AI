import { Router } from 'express';
import { z } from 'zod';
import { generationLimiter } from '../middleware/limits.js';
import { AiError, aiStatus } from '../services/aiProvider.js';
import { combineUat, generateUat, templateUat } from '../services/uatGenerator.js';
import { HttpError } from '../utils/errors.js';
import { EndpointSchema, FormSchema, MAX_ENDPOINTS, MAX_FORMS } from './schemas.js';

export const uatRoutes = Router();

const Body = z.object({
  projectName: z.string().max(100), endpoints: z.array(EndpointSchema).max(MAX_ENDPOINTS), forms: z.array(FormSchema).max(MAX_FORMS),
  focus: z.string().trim().max(500).optional(), useAi: z.boolean().default(false),
});

/** Regenerate from the endpoint map kept with the scan, since the source is already gone. */
uatRoutes.post('/generate', generationLimiter, async (req, res) => {
  const body = Body.parse(req.body);
  if (!body.endpoints.length && !body.forms.length && !body.focus) {
    throw new HttpError(422, 'No endpoints or forms were detected. Describe the feature to test in the focus field.', 'nothing_to_test');
  }
  const ai = aiStatus();
  if (!body.useAi || !ai.ready) {
    res.json({ cases: templateUat(body.endpoints, body.forms, body.focus), generatedBy: null });
    return;
  }
  try {
    res.json({ cases: body.focus ? await generateUat(body) : combineUat(await generateUat(body), templateUat(body.endpoints, body.forms)), generatedBy: ai.label });
  } catch (err) {
    if (err instanceof AiError) throw new HttpError(502, `${err.message}.`, 'ai_failed');
    throw err;
  }
});
