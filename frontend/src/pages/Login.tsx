import { useState, type FormEvent } from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { Logo, ThemeButton } from '../components/Layout';
import { DiffViewer } from '../components/DiffViewer';
import { Notice, SeverityBadge, Spinner } from '../components/ui';
import { useAuth } from '../context/AuthContext';
import { firebaseEnabled } from '../services/firebaseConfig';

const EXAMPLE = {
  startLine: 22,
  before: 'const { items, total } = req.body;\nawait charge(total);',
  after: 'const { items } = parse(req.body);\nconst total = await priceOf(items);\nawait charge(total);',
};

export default function Login() {
  const { user, loading, startLocal } = useAuth();
  const location = useLocation();
  const [mode, setMode] = useState<'in' | 'up'>('in');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ tone: 'error' | 'info'; text: string } | null>(null);

  if (loading) return <Spinner />;
  if (user) return <Navigate to={(location.state as { from?: string } | null)?.from ?? '/'} replace />;

  const attempt = async (fn: (fb: typeof import('../services/firebase')) => Promise<unknown>, success?: string) => {
    setBusy(true);
    setMessage(null);
    const fb = await import('../services/firebase').catch(() => null);
    try {
      if (!fb) throw new Error('Firebase failed to load');
      await fn(fb);
      if (success) setMessage({ tone: 'info', text: success });
    } catch (err) {
      const text = fb ? fb.authMessage(err) : 'Sign-in could not load. Reload the page.';
      if (text) setMessage({ tone: 'error', text });
    } finally {
      setBusy(false);
    }
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void attempt((fb) => (mode === 'in' ? fb.signIn(email, password) : fb.signUp(email, password)));
  };

  return (
    <div className="grid min-h-screen lg:grid-cols-[1.15fr_1fr]">
      <section className="hidden flex-col justify-between gap-10 border-r border-line bg-surface p-12 lg:flex">
        <Logo />
        <div className="max-w-xl">
          <h1 className="text-4xl">Find what the AI got wrong before your users do.</h1>
          <p className="mt-4 max-w-lg text-lg text-muted">Upload a project and get security holes, logic loopholes and invented packages, each with a fix you can paste in.</p>
          <figure className="mt-10">
            <figcaption className="mb-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-sm"><SeverityBadge severity="Critical" /><span>Order total is trusted from the browser</span></figcaption>
            <DiffViewer fix={EXAMPLE} />
          </figure>
        </div>
        <p className="text-sm text-muted">Source files are deleted from the server as soon as scanning finishes.</p>
      </section>

      <main className="flex flex-col p-6 sm:p-10">
        <div className="flex items-center justify-between"><span className="lg:invisible"><Logo /></span><ThemeButton /></div>
        <div className="m-auto w-full max-w-sm py-10">
          {firebaseEnabled ? (
            <>
              <h2 className="text-2xl">{mode === 'in' ? 'Sign in' : 'Create an account'}</h2>
              <form className="mt-6 space-y-4" onSubmit={submit}>
                <div><label className="label" htmlFor="email">Email</label><input id="email" className="field" type="email" autoComplete="email" required value={email} onChange={(e) => setEmail(e.target.value)} /></div>
                <div>
                  <label className="label" htmlFor="password">Password</label>
                  <input id="password" className="field" type="password" required minLength={mode === 'up' ? 8 : undefined} autoComplete={mode === 'in' ? 'current-password' : 'new-password'} value={password} onChange={(e) => setPassword(e.target.value)} />
                  {mode === 'up' && <p className="mt-1 text-sm text-muted">At least 8 characters.</p>}
                </div>
                {message && <Notice tone={message.tone}>{message.text}</Notice>}
                <button className="btn-primary w-full" disabled={busy}>{mode === 'in' ? 'Sign in' : 'Create account'}</button>
              </form>
              <button type="button" className="btn-secondary mt-3 w-full" disabled={busy} onClick={() => attempt((fb) => fb.signInGoogle())}>Continue with Google</button>
              <div className="mt-4 flex flex-wrap justify-between gap-2 text-sm">
                <button type="button" className="text-accent hover:underline" onClick={() => { setMode(mode === 'in' ? 'up' : 'in'); setMessage(null); }}>{mode === 'in' ? 'Create an account' : 'I already have an account'}</button>
                {mode === 'in' && (
                  <button type="button" className="text-accent hover:underline disabled:opacity-50" disabled={busy}
                    onClick={() => (email ? attempt((fb) => fb.resetPassword(email), 'If that account exists, a reset link is on its way.') : setMessage({ tone: 'error', text: 'Enter your email first.' }))}>Forgot password</button>
                )}
              </div>
              <div className="mt-8 border-t border-line pt-6">
                <button type="button" className="btn-ghost w-full" onClick={() => startLocal(true)}>Explore with sample data</button>
              </div>
            </>
          ) : (
            <>
              <h2 className="text-2xl">Start without an account</h2>
              <p className="mt-2 text-muted">Sign-in is not set up yet, so your scans stay in this browser. Add your Firebase settings to <code className="font-mono text-sm">frontend/.env.local</code> to turn on accounts.</p>
              <button type="button" className="btn-primary mt-6 w-full" onClick={() => startLocal(false)}>Start scanning</button>
              <button type="button" className="btn-secondary mt-3 w-full" onClick={() => startLocal(true)}>Open the demo</button>
              <p className="mt-2 text-center text-sm text-muted">The demo shows sample projects. You can clear it at any time.</p>
            </>
          )}
        </div>
      </main>
    </div>
  );
}
