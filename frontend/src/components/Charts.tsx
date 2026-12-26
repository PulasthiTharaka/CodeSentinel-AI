import { useState, type ReactNode } from 'react';
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, LabelList, Line, LineChart, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { formatDate, formatDateTime } from '../services/format';
import { riskScore } from '../services/scoring';
import { CATEGORIES, SEVERITIES, type Category, type LoadRunResult, type ScanSummary, type Severity } from '../types';

const v = (name: string) => `rgb(var(--${name}))`;
const SEVERITY_COLOR: Record<Severity, string> = { Critical: v('critical'), High: v('high'), Medium: v('medium'), Low: v('low'), Info: v('info') };
const AXIS = { stroke: v('line'), tick: { fill: v('muted'), fontSize: 12 }, tickLine: false } as const;

function Tip({ title, rows }: { title?: string; rows: [string, ReactNode, string?][] }) {
  return (
    <div className="rounded-md border border-line bg-raised px-3 py-2 text-xs shadow-lg">
      {title && <p className="mb-1 font-medium">{title}</p>}
      {rows.map(([label, value, color]) => (
        <p key={label} className="flex items-center gap-2">
          {color && <span className="h-2 w-2 rounded-full" style={{ background: color }} />}
          <span className="text-muted">{label}</span><span className="ml-auto pl-3 font-medium tabular-nums">{value}</span>
        </p>
      ))}
    </div>
  );
}

/** Chart panel with a table view of the same numbers. */
export function ChartPanel({ title, note, head, rows, children, className = '' }: {
  title: string; note?: string; head: string[]; rows: (string | number)[][]; children: ReactNode; className?: string;
}) {
  const [table, setTable] = useState(false);
  return (
    <section className={`panel flex flex-col p-5 ${className}`} aria-label={title}>
      <div className="mb-4 flex items-start justify-between gap-3">
        <div><h2 className="text-base">{title}</h2>{note && <p className="mt-0.5 text-sm text-muted">{note}</p>}</div>
        <button type="button" className="shrink-0 rounded px-2 py-1 text-xs font-medium text-muted hover:bg-raised hover:text-ink" aria-pressed={table} onClick={() => setTable(!table)}>
          {table ? 'Show chart' : 'Show table'}
        </button>
      </div>
      {table ? (
        <div className="max-h-64 overflow-auto">
          <table className="w-full text-sm">
            <thead><tr className="border-b border-line">{head.map((h, i) => <th key={h} className={`py-1.5 font-medium text-muted ${i ? 'text-right' : 'text-left'}`}>{h}</th>)}</tr></thead>
            <tbody>{rows.map((r, i) => <tr key={i} className="border-b border-line/60">{r.map((c, j) => <td key={j} className={`py-1.5 ${j ? 'text-right tabular-nums' : ''}`}>{c}</td>)}</tr>)}</tbody>
          </table>
        </div>
      ) : children}
    </section>
  );
}

export function SeverityDonut({ counts }: { counts: Record<Severity, number> }) {
  const data = SEVERITIES.map((s) => ({ name: s, value: counts[s] }));
  const total = data.reduce((n, d) => n + d.value, 0);
  return (
    <ChartPanel title="Severity breakdown" note="Unresolved findings" head={['Severity', 'Findings']} rows={data.map((d) => [d.name, d.value])}>
      <div className="flex flex-1 flex-wrap items-center justify-center gap-6">
        <div className="relative h-44 w-44 shrink-0">
          {total > 0 ? (
            <ResponsiveContainer>
              <PieChart>
                <Pie data={data.filter((d) => d.value)} dataKey="value" nameKey="name" innerRadius="68%" outerRadius="100%" startAngle={90} endAngle={-270} stroke={v('surface')} strokeWidth={2} isAnimationActive={false}>
                  {data.filter((d) => d.value).map((d) => <Cell key={d.name} fill={SEVERITY_COLOR[d.name]} />)}
                </Pie>
                <Tooltip content={({ payload }) => { const p = payload?.[0]; return p ? <Tip rows={[[String(p.name), `${p.value} (${Math.round((Number(p.value) / total) * 100)}%)`, SEVERITY_COLOR[p.name as Severity]]]} /> : null; }} />
              </PieChart>
            </ResponsiveContainer>
          ) : <div className="h-full w-full rounded-full border-[18px] border-raised" />}
          <div className="pointer-events-none absolute inset-0 grid place-content-center text-center">
            <span className="text-3xl font-semibold tabular-nums">{total}</span><span className="text-xs text-muted">unresolved</span>
          </div>
        </div>
        <ul className="min-w-36 space-y-1.5 text-sm">
          {data.map((d) => (
            <li key={d.name} className="flex items-center gap-2.5">
              <span className="h-2.5 w-2.5 rounded-sm" style={{ background: SEVERITY_COLOR[d.name] }} />{d.name}<span className="ml-auto font-medium tabular-nums">{d.value}</span>
            </li>
          ))}
        </ul>
      </div>
    </ChartPanel>
  );
}

export function CategoryBars({ counts }: { counts: Record<Category, number> }) {
  const data = CATEGORIES.map((c) => ({ name: c, value: counts[c] }));
  return (
    <ChartPanel title="Issues by category" note="Unresolved findings" head={['Category', 'Findings']} rows={data.map((d) => [d.name, d.value])}>
      <div className="h-56">
        <ResponsiveContainer>
          <BarChart data={data} layout="vertical" margin={{ left: 0, right: 32, top: 0, bottom: 0 }}>
            <XAxis type="number" hide domain={[0, 'dataMax']} />
            <YAxis type="category" dataKey="name" width={138} {...AXIS} axisLine={false} tick={{ fill: v('ink'), fontSize: 12 }} />
            <Tooltip cursor={{ fill: v('raised') }} content={({ payload }) => { const p = payload?.[0]?.payload as { name: string; value: number } | undefined; return p ? <Tip rows={[[p.name, p.value]]} /> : null; }} />
            <Bar dataKey="value" fill={v('low')} radius={[0, 4, 4, 0]} barSize={18} isAnimationActive={false}>
              <LabelList dataKey="value" position="right" fill={v('ink')} fontSize={12} />
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </ChartPanel>
  );
}

export function RiskTrend({ scans }: { scans: ScanSummary[] }) {
  const data = [...scans].reverse().map((s) => ({ id: s.scanId, date: formatDate(s.createdAt), at: s.createdAt, risk: riskScore(s), name: s.projectName }));
  const project = data[0]?.name;
  return (
    <ChartPanel title="Risk score over time" note={`${project ?? 'No project'}. 0 is best, 100 is worst.`} head={['Scan', 'Risk score']} rows={data.map((d) => [formatDateTime(d.at), d.risk])}>
      {data.length < 2 ? (
        <p className="grid h-56 place-content-center text-center text-sm text-muted">Scan this project again to see its trend.</p>
      ) : (
        <div className="h-56">
          <ResponsiveContainer>
            <LineChart data={data} margin={{ left: -18, right: 16, top: 8, bottom: 0 }}>
              <CartesianGrid vertical={false} stroke={v('line')} />
              <XAxis dataKey="id" {...AXIS} minTickGap={32} tickFormatter={(id: string) => new Date(data.find((d) => d.id === id)?.at ?? 0).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })} />
              <YAxis domain={[0, 100]} ticks={[0, 25, 50, 75, 100]} {...AXIS} axisLine={false} />
              <Tooltip cursor={{ stroke: v('muted') }} content={({ payload }) => { const p = payload?.[0]?.payload as (typeof data)[number] | undefined; return p ? <Tip title={formatDateTime(p.at)} rows={[['Risk score', p.risk, v('low')]]} /> : null; }} />
              <Line dataKey="risk" stroke={v('low')} strokeWidth={2} dot={{ r: 4, fill: v('low'), stroke: v('surface'), strokeWidth: 2 }} activeDot={{ r: 6 }} isAnimationActive={false} />
            </LineChart>
          </ResponsiveContainer>
        </div>
      )}
    </ChartPanel>
  );
}

type Timeline = LoadRunResult['timeline'];

export function LatencyChart({ timeline }: { timeline: Timeline }) {
  return (
    <ChartPanel title="Response time" note="Milliseconds, per second of the run" className="lg:col-span-2" head={['Second', 'p95 ms', 'p99 ms']} rows={timeline.map((p) => [p.t, p.p95, p.p99])}>
      <div className="mb-2 flex gap-4 text-xs text-muted">
        <span className="flex items-center gap-1.5"><span className="h-0.5 w-4 bg-low" />p95</span>
        <span className="flex items-center gap-1.5"><span className="h-0.5 w-4 bg-high" />p99</span>
      </div>
      <div className="h-60">
        <ResponsiveContainer>
          <LineChart data={timeline} margin={{ left: -8, right: 12, top: 4, bottom: 0 }}>
            <CartesianGrid vertical={false} stroke={v('line')} />
            <XAxis dataKey="t" {...AXIS} minTickGap={28} unit="s" /><YAxis {...AXIS} axisLine={false} />
            <Tooltip cursor={{ stroke: v('muted') }} content={({ payload }) => { const p = payload?.[0]?.payload as Timeline[number] | undefined; return p ? <Tip title={`Second ${p.t}`} rows={[['p99', `${p.p99} ms`, v('high')], ['p95', `${p.p95} ms`, v('low')]]} /> : null; }} />
            <Line dataKey="p95" stroke={v('low')} strokeWidth={2} dot={false} isAnimationActive={false} />
            <Line dataKey="p99" stroke={v('high')} strokeWidth={2} dot={false} isAnimationActive={false} />
          </LineChart>
        </ResponsiveContainer>
      </div>
    </ChartPanel>
  );
}

export function RateChart({ timeline, field, title, unit, color }: { timeline: Timeline; field: 'rps' | 'errorRate'; title: string; unit: string; color: 'low' | 'critical' }) {
  return (
    <ChartPanel title={title} head={['Second', unit]} rows={timeline.map((p) => [p.t, p[field]])}>
      <div className="h-44">
        <ResponsiveContainer>
          <AreaChart data={timeline} margin={{ left: -18, right: 12, top: 4, bottom: 0 }}>
            <CartesianGrid vertical={false} stroke={v('line')} />
            <XAxis dataKey="t" {...AXIS} minTickGap={28} unit="s" /><YAxis {...AXIS} axisLine={false} />
            <Tooltip cursor={{ stroke: v('muted') }} content={({ payload }) => { const p = payload?.[0]?.payload as Timeline[number] | undefined; return p ? <Tip title={`Second ${p.t}`} rows={[[unit, p[field], v(color)]]} /> : null; }} />
            <Area dataKey={field} stroke={v(color)} strokeWidth={2} fill={v(color)} fillOpacity={0.15} isAnimationActive={false} />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </ChartPanel>
  );
}
