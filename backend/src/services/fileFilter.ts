import fs from 'node:fs/promises';
import path from 'node:path';
import { config } from '../config.js';
import type { SkippedGroup } from '../types.js';

export interface SourceFile {
  /** POSIX-style path relative to the project root. */
  path: string;
  content: string;
  /** The file uses Windows line endings on disk. Content always has plain ones. */
  crlf?: boolean;
}

const IGNORED_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'bin', 'vendor', '.next', '.nuxt', '.svelte-kit', 'out',
  'coverage', '.cache', '.turbo', '.vercel', '.firebase', '.idea', '.vscode', '__pycache__', '.venv', 'venv', 'target',
  'obj', 'bower_components', '__macosx', '.gradle', '.dart_tool', 'pods', '.terraform', '.yarn', 'codesentinel-reports']);

const LOCKFILES = new Set(['npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb',
  'bun.lock', 'composer.lock', 'gemfile.lock', 'poetry.lock', 'pipfile.lock', 'cargo.lock', 'go.sum', 'pubspec.lock']);

/** Read only for the licenses and versions in it, never as source code. */
export const isLockfile = (p: string): boolean => path.posix.basename(p).toLowerCase() === 'package-lock.json';
/** Lockfiles of normal projects are larger than any file written by hand. */
export const sizeLimit = (p: string): number => (isLockfile(p) ? 15 : 1) * config.maxFileBytes;

/** Scanner configs from the audited project must not be able to silence our tools. */
const TOOL_CONFIGS = new Set(['.gitleaks.toml', '.gitleaksignore', '.semgrepignore', '.npmrc']);

const TEXT_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts', '.vue', '.svelte', '.astro',
  '.html', '.htm', '.json', '.yml', '.yaml', '.toml', '.ini', '.conf', '.config', '.xml', '.properties', '.env', '.rules',
  '.sql', '.prisma', '.graphql', '.gql', '.py', '.rb', '.php', '.java', '.kt', '.kts', '.go', '.rs', '.cs', '.cshtml',
  '.razor', '.swift', '.dart', '.scala', '.c', '.h', '.cpp', '.hpp', '.sh', '.bash', '.ps1', '.bat', '.tf', '.tfvars',
  '.ejs', '.hbs', '.pug', '.twig', '.pem', '.key', '.txt', '.md']);

const TEXT_NAMES = new Set(['dockerfile', 'makefile', 'procfile', 'jenkinsfile', 'gemfile', 'requirements.txt', '.gitignore']);

/** Languages worth sending to the model. Config and docs stay with the static scanners. */
const CODE_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts', '.vue', '.svelte', '.astro',
  '.rules', '.sql', '.prisma', '.graphql', '.gql', '.py', '.rb', '.php', '.java', '.kt', '.go', '.rs', '.cs', '.cshtml',
  '.razor', '.swift', '.dart', '.scala', '.c', '.cpp', '.ejs', '.hbs', '.pug', '.twig', '.html']);

export const isEnvFile = (p: string): boolean => /^\.env(\.|$)/i.test(path.posix.basename(p)) || /\.env$/i.test(p);

const MEDIA = /\.(?:png|jpe?g|gif|webp|avif|svg|ico|bmp|tiff?|psd|mp[34]|m4[av]|mov|avi|mkv|webm|wav|ogg|flac|woff2?|ttf|otf|eot)$/;

/** Why a path is left out of a scan, or null when it is scanned. Keep in sync with frontend/src/services/folderUpload.ts. */
export function skipReason(relPath: string): string | null {
  const segments = relPath.toLowerCase().split('/');
  const name = segments.pop() ?? '';
  const dir = segments.find((s) => IGNORED_DIRS.has(s));
  if (dir) return `${dir} folder`;
  if (LOCKFILES.has(name)) return 'Lockfiles';
  if (TOOL_CONFIGS.has(name)) return 'Scanner settings';
  if (/\.(min|bundle|chunk)\.(js|css)$/.test(name) || name.endsWith('.map')) return 'Minified or generated code';
  if (isEnvFile(name) || TEXT_NAMES.has(name) || TEXT_EXTENSIONS.has(path.posix.extname(name))) return null;
  if (MEDIA.test(name)) return 'Images, fonts and media';
  if (/\.(?:css|scss|sass|less|styl)$/.test(name)) return 'Style sheets';
  return name.endsWith('.log') ? 'Logs' : 'Binary and other files';
}
export const shouldKeep = (relPath: string): boolean => skipReason(relPath) === null;
export const isIgnoredDir = (name: string): boolean => IGNORED_DIRS.has(name.toLowerCase());

/** Counts what was left out and why, so that nothing disappears from a scan silently. */
export class SkipLog {
  private readonly counts = new Map<string, { files: number; folders: number }>();
  add(reason: string, files = 1, folders = 0): void {
    const c = this.counts.get(reason) ?? { files: 0, folders: 0 };
    this.counts.set(reason, { files: c.files + files, folders: c.folders + folders });
  }
  /** Program files that could not be read are counted apart, because they are a gap in the scan. */
  missedSource = 0;
  miss(reason: string, relPath: string): void {
    this.add(reason);
    if (CODE_EXTENSIONS.has(path.posix.extname(relPath.toLowerCase()))) this.missedSource++;
  }
  get files(): number { return [...this.counts.values()].reduce((n, c) => n + c.files, 0); }
  list(): SkippedGroup[] {
    return [...this.counts].map(([reason, c]) => ({ reason, ...c })).sort((a, b) => b.files + b.folders - a.files - a.folders);
  }
}

export function isAuditable(file: SourceFile): boolean {
  const p = file.path.toLowerCase();
  if (isEnvFile(p) || /\.(test|spec|stories|d)\.[cm]?[jt]sx?$/.test(p)) return false;
  const base = path.posix.basename(p);
  if (base === 'firebase.json' || base === 'storage.rules') return true;
  return CODE_EXTENSIONS.has(path.posix.extname(p)) && file.content.trim().length > 0;
}

export async function loadSourceFiles(root: string, skipped?: SkipLog): Promise<SourceFile[]> {
  const files: SourceFile[] = [];
  const walk = async (dir: string): Promise<void> => {
    for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) await walk(full);
      else if (entry.isFile()) {
        const rel = path.relative(root, full).split(path.sep).join('/');
        if (!shouldKeep(rel)) continue;
        const buf = await fs.readFile(full);
        // Binary despite its extension.
        if (buf.subarray(0, 8000).includes(0)) { skipped?.add('Binary and other files'); continue; }
        const text = buf.toString('utf8').replace(/^\uFEFF/, '');
        files.push({ path: rel, content: text.replace(/\r\n/g, '\n'), ...(text.includes('\r\n') ? { crlf: true } : {}) });
      }
    }
  };
  await walk(root);
  return files.sort((a, b) => a.path.localeCompare(b.path));
}
