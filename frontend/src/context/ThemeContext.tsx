import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react';

type Theme = 'dark' | 'light';
const Ctx = createContext<{ theme: Theme; toggle: () => void } | null>(null);

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setTheme] = useState<Theme>(() => (document.documentElement.dataset.theme === 'light' ? 'light' : 'dark'));
  const toggle = useCallback(() => {
    const next = theme === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem('cs-theme', next);
    } catch {
      // Not remembered, but still applied.
    }
    setTheme(next);
  }, [theme]);
  return <Ctx.Provider value={useMemo(() => ({ theme, toggle }), [theme, toggle])}>{children}</Ctx.Provider>;
}

export function useTheme() {
  const value = useContext(Ctx);
  if (!value) throw new Error('useTheme needs ThemeProvider');
  return value;
}
