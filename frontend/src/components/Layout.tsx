import { motion } from 'framer-motion';
import { Download, FlaskConical, Gauge, History, LayoutDashboard, LogOut, Menu, Moon, ScanSearch, Sun, X } from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link, NavLink, Outlet, useLocation } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { useScans } from '../context/ScanContext';
import { useTheme } from '../context/ThemeContext';
import { DemoBanner } from './DemoData';
import { Notice } from './ui';

const NAV = [
  { to: '/', label: 'Overview', icon: LayoutDashboard },
  { to: '/scan', label: 'New scan', icon: ScanSearch },
  { to: '/history', label: 'History', icon: History },
  { to: '/uat', label: 'UAT cases', icon: FlaskConical },
  { to: '/load', label: 'Load testing', icon: Gauge },
  { to: '/reports', label: 'Reports', icon: Download },
];

export const Logo = () => (
  <span className="flex items-center gap-2.5 font-semibold tracking-tight">
    <img src="/favicon.svg" alt="" className="h-7 w-7" />CodeSentinel AI
  </span>
);

export function ThemeButton() {
  const { theme, toggle } = useTheme();
  const label = theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode';
  return <button type="button" className="btn-ghost" onClick={toggle} aria-label={label} title={label}>{theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}</button>;
}

export function Layout() {
  const { user, signOut } = useAuth();
  const { active, scanError, clearScanError, retrySave } = useScans();
  const { pathname } = useLocation();
  const [open, setOpen] = useState(false);
  useEffect(() => { setOpen(false); window.scrollTo(0, 0); }, [pathname]);
  const running = active && active.status?.state !== 'done';

  const nav = (
    <nav aria-label="Main" className="flex flex-col gap-1">
      {NAV.map(({ to, label, icon: Icon }) => (
        <NavLink key={to} to={to} end={to === '/'} className={({ isActive }) =>
          `flex min-h-10 items-center gap-3 rounded-md px-3 text-sm font-medium transition-colors ${isActive ? 'bg-raised text-ink' : 'text-muted hover:bg-raised/60 hover:text-ink'}`}>
          <Icon className="h-4 w-4" aria-hidden />{label}
        </NavLink>
      ))}
    </nav>
  );
  const account = (
    <div className="flex items-center gap-1 border-t border-line pt-3">
      <span className="min-w-0 flex-1 truncate px-3 text-sm" title={user?.name}>{user?.name}</span>
      <button type="button" className="btn-ghost" onClick={() => void signOut()} aria-label="Sign out" title="Sign out"><LogOut className="h-4 w-4" /></button>
    </div>
  );

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[232px_1fr]">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded focus:bg-surface focus:p-3">Skip to content</a>
      <aside className="sticky top-0 hidden h-screen flex-col gap-6 border-r border-line bg-surface p-4 lg:flex">
        <div className="flex items-center justify-between pl-1"><Link to="/"><Logo /></Link></div>
        {nav}
        <div className="mt-auto space-y-2"><div className="flex items-center justify-between pl-3 text-sm text-muted">Theme<ThemeButton /></div>{account}</div>
      </aside>
      <div className="sticky top-0 z-30 border-b border-line bg-surface lg:hidden">
        <div className="flex h-14 items-center justify-between px-4">
          <Link to="/"><Logo /></Link>
          <div className="flex"><ThemeButton />
            <button type="button" className="btn-ghost" aria-expanded={open} aria-label={open ? 'Close menu' : 'Open menu'} onClick={() => setOpen(!open)}>{open ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}</button>
          </div>
        </div>
        {open && <div className="space-y-3 border-t border-line p-4">{nav}{account}</div>}
      </div>
      <main id="main" className="min-w-0 px-4 py-6 sm:px-8 sm:py-8">
        <div className="mx-auto max-w-6xl">
          <div className="space-y-3 [&:not(:empty)]:mb-6">
            <DemoBanner />
            {scanError && (
              <Notice tone="error" action={<div className="flex gap-2">
                {retrySave && <button type="button" className="btn-secondary" onClick={retrySave}>Save again</button>}
                {!retrySave && <button type="button" className="btn-ghost" onClick={clearScanError}>Dismiss</button>}
              </div>}>{scanError}</Notice>
            )}
            {running && pathname !== '/scan' && (
              <Notice action={<Link className="font-medium text-accent hover:underline" to="/scan">View progress</Link>}>
                Scan running: {active.status?.stage ?? 'Starting'} ({active.status?.progress ?? 0}%)
              </Notice>
            )}
          </div>
          <motion.div key={pathname} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.14 }}>
            <Outlet />
          </motion.div>
        </div>
      </main>
    </div>
  );
}
