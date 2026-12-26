import type { SubScore } from '../services/scorecard';
import { scoreLabel } from '../services/scoring';

const TONE = { good: 'bg-good', medium: 'bg-medium', high: 'bg-high', critical: 'bg-critical' } as const;

export function ScoreCards({ scores }: { scores: SubScore[] }) {
  return (
    <section className="panel" aria-label="Sub-scores">
      <dl className="grid sm:grid-cols-2 xl:grid-cols-3">
        {scores.map(({ key, label, score, detail }) => {
          const state = score === null ? null : scoreLabel(score);
          return (
            <div key={key} className="p-4 sm:px-5">
              <dt className="text-sm font-medium">{label}</dt>
              <dd>
                <p className="mt-1 flex items-baseline gap-2">
                  <span className="text-2xl font-semibold tabular-nums">{score ?? '–'}</span>
                  <span className="text-sm text-muted">{state?.label ?? 'Not checked'}</span>
                </p>
                <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-raised" aria-hidden>
                  {state && <div className={`h-full rounded-full ${TONE[state.tone]}`} style={{ width: `${Math.max(score!, 2)}%` }} />}
                </div>
                <p className="mt-2 text-sm text-muted">{detail}</p>
              </dd>
            </div>
          );
        })}
      </dl>
    </section>
  );
}
