import { createWriteStream } from 'node:fs';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { config } from '../config.js';
import { HttpError } from '../utils/errors.js';

export interface RepoRef {
  owner: string;
  repo: string;
  branch: string | null;
}

/** Accept only https://github.com/<owner>/<repo>[/tree/<branch>]; nothing else is ever fetched. */
export function parseGithubUrl(input: string): RepoRef {
  const bad = () => new HttpError(400, 'Enter a public repository URL such as https://github.com/owner/repo.', 'bad_repo_url');
  let url: URL;
  try {
    url = new URL(input.trim());
  } catch {
    throw bad();
  }
  if (url.protocol !== 'https:' || !['github.com', 'www.github.com'].includes(url.host) || url.username || url.password) throw bad();
  const [owner = '', rawRepo = '', tree, ...rest] = url.pathname.split('/').filter(Boolean);
  const repo = rawRepo.replace(/\.git$/, '');
  if (!/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(owner) || !/^[A-Za-z0-9._-]{1,100}$/.test(repo) || /^\.+$/.test(repo)) throw bad();
  let branch: string | null = null;
  if (tree === 'tree' && rest.length) {
    branch = decodeURIComponent(rest.join('/'));
    if (!/^[A-Za-z0-9._/-]{1,200}$/.test(branch) || branch.includes('..')) throw bad();
  }
  return { owner, repo, branch };
}

/**
 * Download the repository as a ZIP instead of running `git clone`: no hooks, submodules, LFS
 * or host git credentials are involved, and the size limit applies while streaming.
 */
export async function downloadRepo(ref: RepoRef, zipPath: string, signal: AbortSignal): Promise<void> {
  const target = ref.branch ? `refs/heads/${ref.branch}` : 'HEAD';
  const url = `https://codeload.github.com/${ref.owner}/${ref.repo}/zip/${target}`;
  const res = await fetch(url, { redirect: 'error', signal: AbortSignal.any([signal, AbortSignal.timeout(120_000)]) })
    .catch((err: unknown) => {
      if (signal.aborted) throw err;
      throw new HttpError(502, 'GitHub could not be reached.', 'github_unreachable');
    });
  if (res.status === 404) throw new HttpError(404, 'Repository or branch not found, or the repository is private.', 'repo_not_found');
  if (!res.ok || !res.body) throw new HttpError(502, `GitHub returned status ${res.status}.`, 'github_error');
  let size = 0;
  const limiter = new Transform({
    transform(chunk: Buffer, _enc, cb) {
      size += chunk.length;
      if (size > config.maxUploadBytes) cb(new HttpError(413, 'The repository archive exceeds the upload size limit.', 'repo_too_large'));
      else cb(null, chunk);
    },
  });
  await pipeline(Readable.fromWeb(res.body as Parameters<typeof Readable.fromWeb>[0]), limiter, createWriteStream(zipPath, { flags: 'wx' }));
}
