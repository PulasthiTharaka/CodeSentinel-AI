import { Check, Copy } from 'lucide-react';
import { useEffect, useState } from 'react';

export function CopyButton({ text, label = 'Copy', small }: { text: string; label?: string; small?: boolean }) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle');
  useEffect(() => {
    if (state === 'idle') return;
    const t = setTimeout(() => setState('idle'), 2000);
    return () => clearTimeout(t);
  }, [state]);
  const Icon = state === 'copied' ? Check : Copy;
  return (
    <button type="button" aria-live="polite" className={small ? 'inline-flex items-center gap-1.5 rounded px-2 py-1 text-xs hover:bg-raised hover:text-ink' : 'btn-secondary'}
      onClick={() => navigator.clipboard.writeText(text).then(() => setState('copied'), () => setState('failed'))}>
      <Icon className={small ? 'h-3.5 w-3.5' : 'h-4 w-4'} aria-hidden />{state === 'copied' ? 'Copied' : state === 'failed' ? 'Copy failed' : label}
    </button>
  );
}
