import type { SkippedGroup } from '../types';

/**
 * Leaves files out of a folder before anything is sent. Keep the lists in sync with backend/src/services/fileFilter.ts,
 * which applies them again, so a mistake here can only cost upload time.
 */
const IGNORED_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'bin', 'vendor', '.next', '.nuxt', '.svelte-kit', 'out',
  'coverage', '.cache', '.turbo', '.vercel', '.firebase', '.idea', '.vscode', '__pycache__', '.venv', 'venv', 'target',
  'obj', 'bower_components', '__macosx', '.gradle', '.dart_tool', 'pods', '.terraform', '.yarn', 'codesentinel-reports']);
const LOCKFILES = new Set(['npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb',
  'bun.lock', 'composer.lock', 'gemfile.lock', 'poetry.lock', 'pipfile.lock', 'cargo.lock', 'go.sum', 'pubspec.lock']);
const TOOL_CONFIGS = new Set(['.gitleaks.toml', '.gitleaksignore', '.semgrepignore', '.npmrc']);
const TEXT_NAMES = new Set(['dockerfile', 'makefile', 'procfile', 'jenkinsfile', 'gemfile', 'requirements.txt', '.gitignore']);
const TEXT = /\.(?:[cm]?[jt]sx?|vue|svelte|astro|html?|json|ya?ml|toml|ini|conf|config|xml|properties|env|rules|sql|prisma|graphql|gql|py|rb|php|java|kts?|go|rs|cs|cshtml|razor|swift|dart|scala|[ch]|[ch]pp|sh|bash|ps1|bat|tf|tfvars|ejs|hbs|pug|twig|pem|key|txt|md)$/;
const MEDIA = /\.(?:png|jpe?g|gif|webp|avif|svg|ico|bmp|tiff?|psd|mp[34]|m4[av]|mov|avi|mkv|webm|wav|ogg|flac|woff2?|ttf|otf|eot)$/;
const MAX_FILE_BYTES = 1024 * 1024;

export function skipReason(relPath: string, size = 0): string | null {
  const segments = relPath.toLowerCase().split('/');
  const name = segments.pop() ?? '';
  const dir = segments.find((s) => IGNORED_DIRS.has(s));
  if (dir) return `${dir} folder`;
  if (LOCKFILES.has(name)) return 'Lockfiles';
  if (TOOL_CONFIGS.has(name)) return 'Scanner settings';
  if (/\.(min|bundle|chunk)\.(js|css)$/.test(name) || name.endsWith('.map')) return 'Minified or generated code';
  if (/^\.env(\.|$)/.test(name) || TEXT_NAMES.has(name) || TEXT.test(name)) return size > (name === 'package-lock.json' ? 15 : 1) * MAX_FILE_BYTES ? 'Files over 1 MB' : null;
  if (MEDIA.test(name)) return 'Images, fonts and media';
  if (/\.(?:css|scss|sass|less|styl)$/.test(name)) return 'Style sheets';
  return name.endsWith('.log') ? 'Logs' : 'Binary and other files';
}

export interface FolderFile { path: string; file: File }
export interface FolderPlan {
  name: string;
  keep: FolderFile[];
  bytes: number;
  found: number;
  skipped: SkippedGroup[];
}

/** Sort the files of a folder picker into those to send and those to leave out. */
export function planFolder(files: ArrayLike<File>): FolderPlan {
  const plan: FolderPlan = { name: '', keep: [], bytes: 0, found: files.length, skipped: [] };
  const reasons = new Map<string, number>();
  for (let i = 0; i < files.length; i++) {
    const file = files[i]!;
    // "MyApp/src/a.ts": the first part is the chosen folder, whose own name must not cause a skip.
    const [top = '', ...rest] = file.webkitRelativePath.split('/');
    plan.name ||= top;
    const path = rest.join('/') || file.name;
    const reason = skipReason(path, file.size);
    if (reason) reasons.set(reason, (reasons.get(reason) ?? 0) + 1);
    else {
      plan.keep.push({ path, file });
      plan.bytes += file.size;
    }
  }
  plan.skipped = [...reasons].map(([reason, n]) => ({ reason, files: n, folders: 0 })).sort((a, b) => b.files - a.files);
  return plan;
}

/** Pack the kept files in the browser. Files that can no longer be read are counted, not hidden. */
export async function packFolder(plan: FolderPlan, onProgress: (percent: number) => void): Promise<{ zip: File; skipped: SkippedGroup[] }> {
  const { default: JSZip } = await import('jszip');
  const zip = new JSZip();
  let unreadable = 0;
  for (const [i, { path, file }] of plan.keep.entries()) {
    try {
      zip.file(path, await file.arrayBuffer(), { createFolders: false });
    } catch {
      unreadable++;
    }
    if (i % 25 === 0) onProgress(Math.round((i / plan.keep.length) * 50));
  }
  const blob = await zip.generateAsync({ type: 'blob', compression: 'DEFLATE', compressionOptions: { level: 6 } }, (m) => onProgress(50 + Math.round(m.percent / 2)));
  return {
    zip: new File([blob], 'project.zip', { type: 'application/zip' }),
    skipped: [...plan.skipped, ...(unreadable ? [{ reason: 'Files without permission', files: unreadable, folders: 0 }] : [])].slice(0, 80),
  };
}
