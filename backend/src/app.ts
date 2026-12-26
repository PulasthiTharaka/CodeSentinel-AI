import cors from 'cors';
import express, { type NextFunction, type Request, type Response } from 'express';
import helmet from 'helmet';
import multer from 'multer';
import { ZodError } from 'zod';
import { config, localPathScans } from './config.js';
import { requireAuth } from './middleware/auth.js';
import { apiLimiter } from './middleware/limits.js';
import { liveRoutes } from './routes/live.routes.js';
import { loadtestRoutes } from './routes/loadtest.routes.js';
import { scanRoutes } from './routes/scan.routes.js';
import { uatRoutes } from './routes/uat.routes.js';
import { aiStatus } from './services/aiProvider.js';
import { HttpError } from './utils/errors.js';
import { gitleaksVersion, k6Version, semgrepVersion } from './utils/exec.js';

const LOOPBACK = /^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/;

export function createApp() {
  const app = express();
  app.set('trust proxy', config.trustProxy);
  app.disable('x-powered-by');
  app.use(helmet());
  app.use(cors({ origin: config.corsOrigins, methods: ['GET', 'POST', 'DELETE'], allowedHeaders: ['Authorization', 'Content-Type'], maxAge: 600 }));

  if (config.allowUnauthenticated) {
    // With no sign-in, other websites must not reach the API through DNS rebinding or form posts.
    app.use((req, _res, next) => {
      const { origin } = req.headers;
      if (!LOOPBACK.test(req.headers.host ?? '') || (origin && !config.corsOrigins.includes(origin))) throw new HttpError(403, 'Request blocked.', 'forbidden');
      next();
    });
  }
  app.use('/api', apiLimiter);

  app.get('/api/health', async (_req, res) => {
    const [semgrep, gitleaks, k6] = await Promise.all([semgrepVersion(), gitleaksVersion(), k6Version()]);
    res.json({
      status: 'ok',
      authRequired: !(config.allowUnauthenticated && !config.firebaseProjectId),
      authConfigured: config.firebaseProjectId !== '' || config.allowUnauthenticated,
      ai: aiStatus(), semgrep: semgrep !== null, gitleaks: gitleaks !== null, k6: k6 !== null,
      k6Runner: config.k6RunnerEnabled, k6Limits: { hosts: config.k6AllowedHosts, vus: config.k6MaxVus, durationSec: config.k6MaxDurationSec },
      localPathScan: localPathScans(), liveCheck: { anyHost: localPathScans(), hosts: config.liveCheckHosts },
      maxUploadMb: config.maxUploadBytes / 1024 / 1024,
    });
  });

  app.use('/api', requireAuth, express.json({ limit: '3mb' }));
  app.use('/api/scans', scanRoutes);
  app.use('/api/uat', uatRoutes);
  app.use('/api/loadtest', loadtestRoutes);
  app.use('/api/live', liveRoutes);
  app.use((_req, _res, next) => next(new HttpError(404, 'Not found.', 'not_found')));

  app.use((err: unknown, _req: Request, res: Response, next: NextFunction) => {
    if (res.headersSent) return next(err);
    let status = 500;
    let code = 'internal';
    let message = 'Something went wrong on the server.';
    if (err instanceof HttpError) ({ status, code, message } = err);
    else if (err instanceof ZodError) {
      const issue = err.issues[0];
      [status, code, message] = [400, 'invalid_request', `Invalid request: ${[issue?.path.join('.'), issue?.message].filter(Boolean).join(': ')}`];
    } else if (err instanceof multer.MulterError) {
      const large = err.code === 'LIMIT_FILE_SIZE';
      [status, code, message] = [large ? 413 : 400, 'upload_error', large ? `The file exceeds the ${config.maxUploadBytes / 1024 / 1024} MB limit.` : 'The upload is not valid.'];
    } else if (typeof (err as { status?: unknown }).status === 'number' && (err as { status: number }).status < 500) {
      [status, code, message] = [(err as { status: number }).status, 'invalid_request', 'The request body is not valid.'];
    } else console.error(err);
    res.status(status).json({ error: { code, message } });
  });
  return app;
}
