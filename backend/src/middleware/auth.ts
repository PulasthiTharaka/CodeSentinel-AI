import type { NextFunction, Request, Response } from 'express';
import { createRemoteJWKSet, errors, jwtVerify } from 'jose';
import { config } from '../config.js';
import { HttpError } from '../utils/errors.js';

const jwks = createRemoteJWKSet(new URL('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com'));

/** Verify a Firebase ID token against Google's public keys. No service account is needed. */
export async function requireAuth(req: Request, res: Response, next: NextFunction): Promise<void> {
  const token = req.headers.authorization?.match(/^Bearer (.+)$/)?.[1];
  if (!config.firebaseProjectId) {
    if (!config.allowUnauthenticated) throw new HttpError(503, 'Authentication is not configured on the server.', 'auth_not_configured');
    res.locals.uid = 'local';
    return next();
  }
  if (!token) throw new HttpError(401, 'Sign in to continue.', 'unauthenticated');
  try {
    const { payload } = await jwtVerify(token, jwks, {
      algorithms: ['RS256'], audience: config.firebaseProjectId, issuer: `https://securetoken.google.com/${config.firebaseProjectId}`,
      requiredClaims: ['sub', 'exp', 'iat'],
    });
    if (!payload.sub) throw new HttpError(401, 'Your session is invalid. Sign in again.', 'unauthenticated');
    res.locals.uid = payload.sub;
  } catch (err) {
    if (err instanceof errors.JWKSTimeout || (err instanceof TypeError)) throw new HttpError(503, 'Sign-in could not be verified right now.', 'auth_unavailable');
    throw new HttpError(401, 'Your session is invalid. Sign in again.', 'unauthenticated');
  }
  next();
}

export const uidOf = (res: Response): string => res.locals.uid as string;
