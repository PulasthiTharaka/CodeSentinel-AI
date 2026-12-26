import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { demoFlag } from '../services/demoMode';
import { firebaseEnabled } from '../services/firebaseConfig';

export interface AppUser { uid: string; name: string; /** Uses the app without an account. */ isLocal: boolean }
interface AuthValue { user: AppUser | null; loading: boolean; startLocal: (withDemo: boolean) => void; signOut: () => Promise<void> }

const Ctx = createContext<AuthValue | null>(null);
const LOCAL: AppUser = { uid: 'demo', name: 'Local user', isLocal: true };
const FLAG = 'cs-demo-session';

const session = {
  get: () => { try { return sessionStorage.getItem(FLAG) === '1'; } catch { return false; } },
  set: (on: boolean) => { try { if (on) sessionStorage.setItem(FLAG, '1'); else sessionStorage.removeItem(FLAG); } catch { /* not remembered */ } },
};

export function AuthProvider({ children }: { children: ReactNode }) {
  const [local, setLocal] = useState(session.get);
  const [account, setAccount] = useState<AppUser | null>(null);
  const [loading, setLoading] = useState(firebaseEnabled);

  useEffect(() => {
    if (!firebaseEnabled) return;
    let stop = () => {};
    let cancelled = false;
    import('../services/firebase').then(({ watchUser }) => {
      if (cancelled) return;
      stop = watchUser((u) => {
        setAccount(u ? { uid: u.uid, name: u.displayName || u.email || 'Account', isLocal: false } : null);
        if (u) { session.set(false); setLocal(false); }
        setLoading(false);
      });
    }, () => setLoading(false));
    return () => { cancelled = true; stop(); };
  }, []);

  const startLocal = useCallback((withDemo: boolean) => { demoFlag.set(withDemo); session.set(true); setLocal(true); }, []);
  const signOut = useCallback(async () => {
    demoFlag.set(false);
    session.set(false);
    setLocal(false);
    if (account) await (await import('../services/firebase')).signOutUser();
  }, [account]);

  const user = account ?? (local ? LOCAL : null);
  const value = useMemo(() => ({ user, loading, startLocal, signOut }), [user, loading, startLocal, signOut]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth() {
  const value = useContext(Ctx);
  if (!value) throw new Error('useAuth needs AuthProvider');
  return value;
}
