import path from 'node:path';
import { Router, type NextFunction, type Request, type Response } from 'express';
import multer from 'multer';
import { z } from 'zod';
import { config, localPathScans } from '../config.js';
import { uidOf } from '../middleware/auth.js';
import { scanLimiter } from '../middleware/limits.js';
import { shouldKeep } from '../services/fileFilter.js';
import { parseGithubUrl } from '../services/githubFetcher.js';
import { assertLiveTarget } from '../services/liveCheck.js';
import { resolveLocalFolder } from '../services/localSource.js';
import { assertCapacity, cancelScan, getScan, newScanId, startScan, type ScanOptions } from '../services/scanManager.js';
import { createScanDir, removeScanDir } from '../utils/cleanup.js';
import { HttpError } from '../utils/errors.js';

export const scanRoutes = Router();

const flag = (fallback: boolean) => z.union([z.boolean(), z.enum(['true', 'false']).transform((v) => v === 'true')]).default(fallback);
const Options = z.object({ projectName: z.string().trim().max(100).default(''), useAi: flag(true), generateUat: flag(true),
  /** Optional address of a running copy of the app. */
  liveUrl: z.string().trim().max(500).default(''), liveAuthorized: flag(false) });
/** Checked before the scan starts, so that a wrong address is reported at once. */
const optionsOf = ({ useAi, generateUat, liveUrl, liveAuthorized }: z.infer<typeof Options>): ScanOptions => ({ useAi, generateUat, ...(liveUrl ? { liveTarget: assertLiveTarget(liveUrl, liveAuthorized) } : {}) });
const GithubBody = Options.extend({ repoUrl: z.string().max(500) });
const SnippetBody = Options.extend({
  code: z.string().min(1).max(config.maxSnippetBytes),
  filename: z.string().regex(/^[A-Za-z0-9_-][A-Za-z0-9._-]{0,80}$/).default('snippet.ts'),
});

/** What the browser left out of a folder upload. Only shown to the user, and only counts. */
const Skipped = z.array(z.object({ reason: z.string().max(60), files: z.number().int().min(0).max(10_000_000), folders: z.number().int().min(0).max(10_000_000) })).max(80);
const ZipBody = Options.extend({
  sourceType: z.enum(['zip', 'folder']).default('zip'),
  skipped: z.string().default('[]').transform((text, ctx): unknown => { try { return JSON.parse(text); } catch { ctx.addIssue({ code: 'custom', message: 'Not valid JSON' }); return z.NEVER; } }).pipe(Skipped),
});
const LocalBody = Options.extend({ path: z.string().min(1).max(1000) });

const upload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, path.join(config.scanRoot, (_req.res as Response).locals.scanId as string)),
    filename: (_req, _file, cb) => cb(null, 'upload.zip'),
  }),
  limits: { fileSize: config.maxUploadBytes, files: 1, fields: 10, fieldSize: 10_000, parts: 12 },
  fileFilter: (_req, file, cb) => (/\.zip$/i.test(file.originalname) ? cb(null, true) : cb(new HttpError(400, 'Upload a .zip file.', 'not_zip'))),
}).single('file');

const capacity = (_req: Request, res: Response, next: NextFunction) => {
  assertCapacity(uidOf(res));
  next();
};

scanRoutes.post('/zip', capacity, scanLimiter, async (req, res) => {
  const id = newScanId();
  res.locals.scanId = id;
  await createScanDir(id);
  try {
    await new Promise<void>((resolve, reject) => upload(req, res, (err: unknown) => (err ? reject(err) : resolve())));
    if (!req.file) throw new HttpError(400, 'Attach a ZIP file.', 'no_file');
    const { sourceType, skipped, ...options } = ZipBody.parse(req.body);
    startScan(id, uidOf(res), options.projectName || req.file.originalname.replace(/\.zip$/i, '').slice(0, 100), sourceType === 'folder' ? { type: 'folder', zipPath: req.file.path, skipped } : { type: 'zip', zipPath: req.file.path }, optionsOf(options));
  } catch (err) {
    await removeScanDir(id).catch(() => undefined);
    throw err;
  }
  res.status(202).json({ scanId: id });
});

const LOOPBACK_CLIENT = /^(?:127(?:\.\d+){3}|::1|::ffff:127(?:\.\d+){3})$/;

/** Scan a folder that is already on this computer. Only for a backend that just its own user can reach. */
scanRoutes.post('/local', (req, _res, next) => {
  // A proxy on this computer, such as the Vite dev server, connects from loopback too, so the address it reports must also be local.
  const clients = [req.socket.remoteAddress ?? '', ...String(req.headers['x-forwarded-for'] ?? '').split(',').filter((s) => s.trim())];
  if (!localPathScans() || !clients.every((c) => LOOPBACK_CLIENT.test(c.trim()))) throw new HttpError(403, 'Folder paths can only be scanned by a local backend with ALLOW_UNAUTHENTICATED=true.', 'local_disabled');
  next();
}, capacity, scanLimiter, async (req, res) => {
  const body = LocalBody.parse(req.body);
  const folder = await resolveLocalFolder(body.path);
  const id = newScanId();
  startScan(id, uidOf(res), body.projectName || path.basename(folder).slice(0, 100), { type: 'local', folder }, optionsOf(body));
  res.status(202).json({ scanId: id });
});

scanRoutes.post('/github', capacity, scanLimiter, (req, res) => {
  const body = GithubBody.parse(req.body);
  const ref = parseGithubUrl(body.repoUrl);
  const id = newScanId();
  startScan(id, uidOf(res), body.projectName || ref.repo, { type: 'github', ref }, optionsOf(body));
  res.status(202).json({ scanId: id });
});

scanRoutes.post('/snippet', capacity, scanLimiter, (req, res) => {
  const body = SnippetBody.parse(req.body);
  if (!shouldKeep(body.filename)) throw new HttpError(400, 'That file type is not supported.', 'unsupported_type');
  const id = newScanId();
  startScan(id, uidOf(res), body.projectName || body.filename, { type: 'snippet', filename: body.filename, code: body.code }, optionsOf(body));
  res.status(202).json({ scanId: id });
});

scanRoutes.get('/:id', (req, res) => {
  res.json(getScan(req.params.id, uidOf(res)));
});

scanRoutes.delete('/:id', async (req, res) => {
  await cancelScan(req.params.id, uidOf(res));
  res.status(204).end();
});
