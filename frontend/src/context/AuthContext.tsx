import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { firebaseEnabled } from '../services/firebaseConfig';

export interface AppUser { uid: string; name: string; isDemo: boolean }
interface AuthValue { user: AppUser | null; loading: boolean; startDemo: () => void; signOut: () => Promise<void> }

const Ctx = createContext<AuthValue | null>(null);
const DEMO: AppUser = { uid: 'demo', name: 'Demo user', isDemo: true };
const FLAG = 'cs-demo-session';

const session = {
  get: () => { try { return sessionStorage.getItem(FLAG) === '1'; } catch { return false; } },
  set: (on: boolean) => { try { if (on) sessionStorage.setItem(FLAG, '1'); else sessionStorage.removeItem(FLAG); } catch { /* not remembered */ } },
};

export function AuthProvider({ children }: { children: ReactNode }) {
  const [demo, setDemo] = useState(session.get);
  const [account, setAccount] = useState<AppUser | null>(null);
  const [loading, setLoading] = useState(firebaseEnabled);

  useEffect(() => {
    if (!firebaseEnabled) return;
    let stop = () => {};
    let cancelled = false;
    import('../services/firebase').then(({ watchUser }) => {
      if (cancelled) return;
      stop = watchUser((u) => {
        setAccount(u ? { uid: u.uid, name: u.displayName || u.email || 'Account', isDemo: false } : null);
        if (u) { session.set(false); setDemo(false); }
        setLoading(false);
      });
    }, () => setLoading(false));
    return () => { cancelled = true; stop(); };
  }, []);

  const startDemo = useCallback(() => { session.set(true); setDemo(true); }, []);
  const signOut = useCallback(async () => {
    session.set(false);
    setDemo(false);
    if (account) await (await import('../services/firebase')).signOutUser();
  }, [account]);

  const user = account ?? (demo ? DEMO : null);
  const value = useMemo(() => ({ user, loading, startDemo, signOut }), [user, loading, startDemo, signOut]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth() {
  const value = useContext(Ctx);
  if (!value) throw new Error('useAuth needs AuthProvider');
  return value;
}
