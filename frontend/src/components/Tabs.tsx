import { useRef, type KeyboardEvent, type ReactNode } from 'react';

export interface Tab<T extends string> { id: T; label: string; count?: number }

/** Arrow keys, Home and End move between tabs, as in the ARIA tab pattern. */
export function Tabs<T extends string>({ label, tabs, value, onChange, children }: { label: string; tabs: Tab<T>[]; value: T; onChange: (id: T) => void; children: ReactNode }) {
  const list = useRef<HTMLDivElement>(null);
  const move = (e: KeyboardEvent) => {
    const at = tabs.findIndex((t) => t.id === value);
    const to = { ArrowRight: (at + 1) % tabs.length, ArrowLeft: (at + tabs.length - 1) % tabs.length, Home: 0, End: tabs.length - 1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    onChange(tabs[to]!.id);
    list.current?.querySelectorAll<HTMLButtonElement>('[role="tab"]')[to]?.focus();
  };
  return (
    <>
      <div ref={list} role="tablist" aria-label={label} onKeyDown={move} className="mb-4 flex overflow-x-auto border-b border-line">
        {tabs.map((t) => (
          <button key={t.id} type="button" role="tab" id={`tab-${t.id}`} aria-selected={t.id === value} aria-controls={`panel-${t.id}`} tabIndex={t.id === value ? 0 : -1} onClick={() => onChange(t.id)}
            className={`min-h-11 shrink-0 whitespace-nowrap border-b-2 px-4 text-sm font-medium focus-visible:outline-offset-[-3px] ${t.id === value ? 'border-accent text-ink' : 'border-transparent text-muted hover:text-ink'}`}>
            {t.label}{t.count !== undefined && <span className="ml-1.5 tabular-nums text-muted">{t.count}</span>}
          </button>
        ))}
      </div>
      <div role="tabpanel" id={`panel-${value}`} aria-labelledby={`tab-${value}`}>{children}</div>
    </>
  );
}
