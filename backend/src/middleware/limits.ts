import { ipKeyGenerator, rateLimit } from 'express-rate-limit';
import { config } from '../config.js';

const limiter = (windowMs: number, limit: number, byUser: boolean) => rateLimit({
  windowMs, limit, standardHeaders: 'draft-8', legacyHeaders: false,
  keyGenerator: (req, res) => (byUser && typeof res.locals.uid === 'string' ? `u:${res.locals.uid}` : ipKeyGenerator(req.ip ?? '')),
  message: { error: { code: 'rate_limited', message: 'Too many requests. Wait a while and try again.' } },
});

/** Broad per-IP ceiling; result polling fits comfortably inside it. */
export const apiLimiter = limiter(60_000, 240, false);
export const scanLimiter = limiter(3_600_000, config.scansPerHour, true);
export const generationLimiter = limiter(3_600_000, config.generationsPerHour, true);
