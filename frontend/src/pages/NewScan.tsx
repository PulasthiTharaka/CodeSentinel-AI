import { Check, FileArchive, FolderOpen, Loader2, ShieldCheck, Sparkles, Upload, type LucideIcon } from 'lucide-react';
import { useRef, useState, type FormEvent, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { CONSENT, needsConsent } from '../components/LiveCheckPanel';
import { Checkbox, Notice, PageHeader } from '../components/ui';
import { useScans } from '../context/ScanContext';
import { useAuth } from '../context/AuthContext';
import { api, type ScanStatus } from '../services/api';
import { packFolder, planFolder, type FolderPlan } from '../services/folderUpload';
import { plural } from '../services/format';
import { PHASES, type Phase } from '../types';

type Mode = 'folder' | 'zip' | 'local' | 'github' | 'snippet';
const MODES: { id: Mode; label: string }[] = [{ id: 'folder', label: 'Project folder' }, { id: 'zip', label: 'ZIP file' }, { id: 'local', label: 'Local path' }, { id: 'github', label: 'GitHub repository' }, { id: 'snippet', label: 'Code snippet' }];
const LANGUAGES = [['snippet.ts', 'TypeScript'], ['snippet.tsx', 'React (TSX)'], ['snippet.js', 'JavaScript'], ['snippet.py', 'Python'], ['snippet.php', 'PHP'], ['snippet.java', 'Java'], ['snippet.cs', 'C#'], ['snippet.go', 'Go'], ['snippet.sql', 'SQL'], ['firestore.rules', 'Firestore rules']] as const;

const MODE_KEY = 'cs-scan-mode';
/** Static Only until the user picks otherwise, so no scan costs money or sends code unasked. */
const recallMode = () => { try { return localStorage.getItem(MODE_KEY) === 'ai'; } catch { return false; } };
const COST = { free: 'Free plan', local: 'Runs locally', paid: 'Paid' } as const;

const PHASE_LABEL: Record<Phase, string> = { files: 'Filtering files', static: 'Static rules', graph: 'Cross-file analysis', ai: 'AI deep audit', tests: 'UAT, load and test pack' };

/** Steps of a running scan. Each state has its own words and icon, so color is never the only sign. */
function ScanSteps({ status }: { status: ScanStatus | null }) {
  const done = status?.state === 'done';
  const at = done ? PHASES.length : PHASES.indexOf(status?.phase ?? 'files');
  const withoutAi = done && !status.result?.aiProvider;
  return (
    <ol className="mt-6 space-y-3 text-sm">
      {PHASES.map((p, i) => {
        // The server jumps over the AI step in a static-only scan.
        const skipped = p === 'ai' && (withoutAi || (at > i && status?.ai === false));
        const state = skipped ? 'Not used' : i < at ? 'Done' : i === at && status?.state === 'running' ? 'Now' : 'Waiting';
        return (
          <li key={p} className="flex items-start gap-3" aria-current={state === 'Now' ? 'step' : undefined}>
            <span className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border ${state === 'Done' ? 'border-good text-good' : state === 'Now' ? 'border-accent text-accent' : 'border-line text-muted'}`} aria-hidden>
              {state === 'Done' ? <Check className="h-3.5 w-3.5" /> : state === 'Now' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : null}
            </span>
            <span className="min-w-0 flex-1"><span className={state === 'Now' ? 'font-medium' : state === 'Done' ? '' : 'text-muted'}>{PHASE_LABEL[p]}</span>
              {state === 'Now' && status?.detail && <span className="block tabular-nums text-muted">{status.detail}</span>}</span>
            <span className="text-muted">{state}</span>
          </li>
        );
      })}
    </ol>
  );
}

function ModeOption({ value, checked, disabled, onSelect, icon: Icon, title, tag, children }: {
  value: string; checked: boolean; disabled?: boolean; onSelect: () => void; icon: LucideIcon; title: string; tag?: string | null; children: ReactNode;
}) {
  return (
    <label className={`flex gap-3 rounded-lg border p-4 focus-within:ring-2 focus-within:ring-accent ${checked ? 'border-accent bg-accent/10' : 'border-line bg-canvas'} ${disabled ? 'cursor-not-allowed' : 'cursor-pointer hover:border-accent/60'}`}>
      <input type="radio" name="scan-mode" value={value} checked={checked} disabled={disabled} onChange={onSelect} className="mt-1 h-4 w-4 shrink-0 accent-[rgb(var(--accent))]" />
      <span className="min-w-0 text-sm">
        <span className="flex flex-wrap items-center gap-x-2 gap-y-1 font-medium"><Icon className={`h-4 w-4 ${checked ? 'text-accent' : 'text-muted'}`} aria-hidden />{title}{tag && <span className="rounded border border-line px-1.5 py-0.5 text-xs text-muted">{tag}</span>}</span>
        <span className="mt-1 block space-y-1 text-muted [overflow-wrap:anywhere]">{children}</span>
      </span>
    </label>
  );
}

export default function NewScan() {
  const { user } = useAuth();
  const { health, healthChecked, active, track, cancel } = useScans();
  const [mode, setMode] = useState<Mode>('folder');
  const [folder, setFolder] = useState<FolderPlan | null>(null);
  const [localPath, setLocalPath] = useState('');
  const [packing, setPacking] = useState<number | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [dragging, setDragging] = useState(false);
  const [repoUrl, setRepoUrl] = useState('');
  const [code, setCode] = useState('');
  const [filename, setFilename] = useState<string>(LANGUAGES[0][0]);
  const [projectName, setProjectName] = useState('');
  const [wantsAi, setWantsAi] = useState(recallMode);
  const [generateUat, setGenerateUat] = useState(true);
  const [liveUrl, setLiveUrl] = useState('');
  const [liveAuthorized, setLiveAuthorized] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const folderInput = useRef<HTMLInputElement | null>(null);

  const done = active?.status?.state === 'done';
  if (active) {
    const status = active.status;
    return (
      <>
        <PageHeader title={done ? 'Scan complete' : 'Scan in progress'}>{done ? 'The uploaded source has been deleted from the server.' : 'You can leave this page. The scan keeps running.'}</PageHeader>
        <div className="panel max-w-2xl p-6">
          <div className="flex items-center justify-between gap-4 text-sm" role="status"><span className="font-medium">{status?.stage ?? 'Starting'}</span><span className="tabular-nums text-muted">{status?.progress ?? 0}%</span></div>
          <div className="mt-3 h-2 overflow-hidden rounded-full bg-raised"><div className="h-full rounded-full bg-accent transition-[width] duration-500" style={{ width: `${status?.progress ?? 0}%` }} /></div>
          <ScanSteps status={status} />
          {done && status?.result && <p className="mt-6 text-sm">{status.result.project.coverage.statement}</p>}
          <div className="mt-6 flex flex-wrap gap-2">
            {done
              ? <><Link className="btn-primary" to={`/scans/${active.scanId}`}>View results</Link><button type="button" className="btn-secondary" onClick={() => void cancel()}>Start another scan</button></>
              : <button type="button" className="btn-secondary" onClick={() => void cancel()}>Cancel scan</button>}
          </div>
        </div>
      </>
    );
  }

  const offline = healthChecked && !health;
  const blocked = health !== null && (!health.authConfigured || (health.authRequired && user?.isDemo === true));
  const ai = health?.ai;
  const useAi = wantsAi && ai?.ready === true;
  const pickMode = (next: boolean) => {
    setWantsAi(next);
    try { localStorage.setItem(MODE_KEY, next ? 'ai' : 'static'); } catch { /* The choice lasts until the page closes. */ }
  };
  const maxMb = health?.maxUploadMb ?? 200;
  const modes = MODES.filter((m) => m.id !== 'local' || health?.localPathScan);
  const chooseFolder = (files: FileList | null) => {
    if (!files?.length) return;
    const plan = planFolder(files);
    setFolder(plan.keep.length ? plan : null);
    setError(plan.keep.length ? null : 'No source files were found in that folder.');
  };
  const choose = (f: File | undefined) => {
    if (!f) return;
    setError(!/\.zip$/i.test(f.name) ? 'Choose a .zip file.' : f.size > maxMb * 1024 * 1024 ? `The file is larger than ${maxMb} MB. Remove node_modules and build output, then zip it again.` : null);
    setFile(/\.zip$/i.test(f.name) && f.size <= maxMb * 1024 * 1024 ? f : null);
  };
  const consent = needsConsent(liveUrl);
  const ready = (!consent || liveAuthorized) && (mode === 'folder' ? folder !== null : mode === 'local' ? localPath.trim() !== '' : mode === 'zip' ? file !== null : mode === 'github' ? repoUrl.trim() !== '' : code.trim() !== '');
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const options = { projectName: projectName.trim(), useAi, generateUat, ...(liveUrl.trim() ? { liveUrl: liveUrl.trim(), liveAuthorized: consent && liveAuthorized } : {}) };
    try {
      if (mode === 'folder') {
        setPacking(0);
        const { zip, skipped } = await packFolder(folder!, setPacking);
        setPacking(null);
        if (zip.size > maxMb * 1024 * 1024) throw new Error(`The source files are ${(zip.size / 1024 / 1024).toFixed(0)} MB when packed. The limit is ${maxMb} MB. Choose a folder deeper inside the project.`);
        const { scanId } = await api.scanZip(zip, { ...options, projectName: options.projectName || folder!.name.slice(0, 100) }, skipped);
        track(scanId);
        return;
      }
      const { scanId } = await (mode === 'local' ? api.scanLocal(localPath.trim(), options) : mode === 'zip' ? api.scanZip(file!, options) : mode === 'github' ? api.scanGithub(repoUrl.trim(), options) : api.scanSnippet(code, filename, options));
      track(scanId);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setPacking(null);
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader title="New scan">Scan a whole project at once. Dependencies, build output and images are skipped. Source files are deleted as soon as scanning finishes.</PageHeader>
      <div className="mb-6 max-w-3xl space-y-3 empty:hidden">
        {offline && <Notice tone="warn">The scanning server is not running, so new scans are unavailable. Sample scans still work.</Notice>}
        {blocked && <Notice tone="warn">{health.authConfigured ? 'Live scans need an account. Sign out of the demo and sign in to scan your own code.' : 'The server has no sign-in configured. Set FIREBASE_PROJECT_ID, or ALLOW_UNAUTHENTICATED=true for local use.'}</Notice>}
      </div>
      <form className="panel max-w-3xl" onSubmit={submit}>
        <div role="group" aria-label="Source" className="flex overflow-x-auto overflow-y-hidden border-b border-line px-3">
          {modes.map((m) => (
            <button key={m.id} type="button" aria-pressed={mode === m.id} onClick={() => { setMode(m.id); setError(null); }}
              className={`-mb-px min-h-12 whitespace-nowrap border-b-2 px-3 text-sm font-medium ${mode === m.id ? 'border-accent' : 'border-transparent text-muted hover:text-ink'}`}>{m.label}</button>
          ))}
        </div>
        <div className="space-y-5 p-5 sm:p-6">
          {mode === 'folder' && (
            <div className="rounded-lg border border-line bg-canvas px-6 py-8">
              <div className="text-center">
                <FolderOpen className={`mx-auto h-7 w-7 ${folder ? 'text-accent' : 'text-muted'}`} aria-hidden />
                <p className="mt-3 font-medium [overflow-wrap:anywhere]">{folder ? folder.name : 'Choose the top folder of your project'}</p>
                <p className="mx-auto max-w-md text-sm text-muted">{folder ? `${plural(folder.keep.length, 'file')} to scan, ${folder.bytes < 1024 * 1024 ? `${Math.ceil(folder.bytes / 1024)} KB` : `${(folder.bytes / 1024 / 1024).toFixed(1)} MB`}` : 'Frontend, backend and database rules together, so that problems between them are found.'}</p>
                <button type="button" className="btn-secondary mt-4" onClick={() => folderInput.current?.click()}>{folder ? 'Choose another folder' : 'Select project folder'}</button>
                <input ref={(el) => { folderInput.current = el; el?.setAttribute('webkitdirectory', ''); }} type="file" multiple className="hidden" aria-label="Project folder" onChange={(e) => { chooseFolder(e.target.files); e.target.value = ''; }} />
                {!folder && <p className="mx-auto mt-3 max-w-md text-sm text-muted">Your browser may ask to upload every file. Only the source files are sent: the rest is left out on your computer first.</p>}
              </div>
              {folder && folder.skipped.length > 0 && (
                <details className="mt-5 border-t border-line pt-4 text-sm">
                  <summary className="cursor-pointer font-medium">{plural(folder.found - folder.keep.length, 'file')} left out</summary>
                  <dl className="mt-3 grid gap-x-8 gap-y-1.5 sm:grid-cols-2">{folder.skipped.map((g) => <div key={g.reason} className="flex justify-between gap-4"><dt className="text-muted">{g.reason}</dt><dd className="tabular-nums">{g.files.toLocaleString()}</dd></div>)}</dl>
                </details>
              )}
            </div>
          )}
          {mode === 'local' && (
            <div><label className="label" htmlFor="path">Folder on this computer</label>
              <input id="path" className="field font-mono" spellCheck={false} autoComplete="off" maxLength={1000} placeholder="D:\Projects\MyApp" value={localPath} onChange={(e) => setLocalPath(e.target.value)} />
              <p className="mt-1.5 text-sm text-muted">The backend reads the folder directly, so nothing is uploaded. Your files are never changed. Available only while the app runs locally without sign-in.</p></div>
          )}
          {mode === 'zip' && (
            <div onDragOver={(e) => { e.preventDefault(); setDragging(true); }} onDragLeave={() => setDragging(false)} onDrop={(e) => { e.preventDefault(); setDragging(false); choose(e.dataTransfer.files[0]); }}
              className={`rounded-lg border border-dashed px-6 py-10 text-center ${dragging ? 'border-accent bg-accent/10' : 'border-line bg-canvas'}`}>
              {file ? <FileArchive className="mx-auto h-7 w-7 text-accent" aria-hidden /> : <Upload className="mx-auto h-7 w-7 text-muted" aria-hidden />}
              <p className="mt-3 font-medium [overflow-wrap:anywhere]">{file ? file.name : 'Drop your project ZIP here'}</p>
              <p className="text-sm text-muted">{file ? `${(file.size / 1024 / 1024).toFixed(1)} MB` : `Up to ${maxMb} MB`}</p>
              <button type="button" className="btn-secondary mt-4" onClick={() => input.current?.click()}>{file ? 'Choose another file' : 'Choose file'}</button>
              <input ref={input} type="file" accept=".zip" className="hidden" aria-label="Project ZIP" onChange={(e) => { choose(e.target.files?.[0]); e.target.value = ''; }} />
            </div>
          )}
          {mode === 'github' && (
            <div><label className="label" htmlFor="repo">Repository URL</label>
              <input id="repo" className="field font-mono" type="url" placeholder="https://github.com/owner/repo" value={repoUrl} onChange={(e) => setRepoUrl(e.target.value)} />
              <p className="mt-1.5 text-sm text-muted">Public repositories only. For a branch, use its /tree/branch-name link.</p></div>
          )}
          {mode === 'snippet' && (
            <>
              <div><label className="label" htmlFor="lang">Language</label><select id="lang" className="field sm:w-56" value={filename} onChange={(e) => setFilename(e.target.value)}>{LANGUAGES.map(([f, l]) => <option key={f} value={f}>{l}</option>)}</select></div>
              <div><label className="label" htmlFor="code">Code</label><textarea id="code" className="field h-64 resize-y font-mono text-[13px] leading-5" spellCheck={false} maxLength={200 * 1024} value={code} onChange={(e) => setCode(e.target.value)} /></div>
            </>
          )}
          <div><label className="label" htmlFor="name">Project name <span className="font-normal text-muted">(optional)</span></label>
            <input id="name" className="field sm:w-80" maxLength={100} value={projectName} onChange={(e) => setProjectName(e.target.value)} />
            <p className="mt-1.5 text-sm text-muted">Use the same name each time to see a trend.</p></div>
          <div className="space-y-3"><div><label className="label" htmlFor="live">Address of the running app <span className="font-normal text-muted">(optional)</span></label>
            <input id="live" type="url" pattern="https?://.+" className="field font-mono sm:w-80" placeholder="http://localhost:3000" value={liveUrl} onChange={(e) => { setLiveUrl(e.target.value); setLiveAuthorized(false); }} />
            <p className="mt-1.5 text-sm text-muted">Also checks the live app for missing security headers, unsafe cookies, open CORS and exposed files. Read-only.</p></div>
            {consent && <Checkbox checked={liveAuthorized} onChange={setLiveAuthorized} label={CONSENT} />}</div>
          <fieldset>
            <legend className="label">Scan mode</legend>
            <div className="grid gap-3 sm:grid-cols-2">
              <ModeOption value="static" checked={!useAi} onSelect={() => pickMode(false)} icon={ShieldCheck} title="Static Only" tag="Free, no AI">
                <span className="block">Built-in security and bug rules, secret detection, dependency audit, UAT cases and k6 scripts. No key needed, and your code goes to no AI service.</span>
              </ModeOption>
              <ModeOption value="ai" checked={useAi} disabled={!ai?.ready} onSelect={() => pickMode(true)} icon={Sparkles} title="AI Enhanced" tag={ai?.cost && COST[ai.cost]}>
                {ai?.ready ? <>
                  <span className="block font-medium text-ink">{ai.label} <span className="font-mono text-xs font-normal text-muted">{ai.model}</span></span>
                  <span className="block">Everything in Static Only, plus a review for logic flaws with suggested fixes. {ai.privacy} Detected secrets are removed first.</span>
                </> : <span className="block">{ai ? ai.setup : 'Available when the scanning server is running and has a provider set up.'}</span>}
              </ModeOption>
            </div>
          </fieldset>
          <div className="space-y-3">
            <Checkbox checked={generateUat} onChange={setGenerateUat} label="Generate UAT test cases" />
          </div>
          {error && <Notice tone="error">{error}</Notice>}
          <button className="btn-primary" disabled={!ready || busy || offline || blocked}>{busy && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}{packing !== null ? `Packing files, ${packing}%` : busy ? 'Starting scan' : 'Start scan'}</button>
        </div>
      </form>
    </>
  );
}
