import { useMemo, useState } from 'react';
import type { Plan } from '@cloudgraph/engine';
import { call } from '../api.ts';
import type { PageProps } from '../App.tsx';
import { Problem, SeverityLabel, useAsync, Working } from '../ui.tsx';
import { ComparisonView } from './Comparison.tsx';
import { FixCard } from './Findings.tsx';

export function PlanPage({ data }: PageProps) {
  const [progress, setProgress] = useState('Looking for the cheapest set of changes');
  const { value: plan, error } = useAsync(() => call('plan', [], setProgress), []);
  return (
    <div className="fix-page">
      <h1>Fix plan</h1>
      <p className="muted intro">The cheapest set of changes that cuts the attack paths and leaves everything that is in use working. Each path has to be cut once, and a good cut stops several. After every round the changed environment is analyzed again, because closing one route can open another.</p>
      {error && <Problem>{error}</Problem>}
      {!plan && !error && <Working label={progress} />}
      {plan && (plan.fixes.length ? <PlanView plan={plan} known={new Set(data.analysis.findings.map((f) => f.id))} /> : <p>There is nothing to fix.</p>)}
    </div>
  );
}

function PlanView({ plan, known }: { plan: Plan; known: ReadonlySet<string> }) {
  const [off, setOff] = useState<ReadonlySet<string>>(new Set());
  const edits = useMemo(() => plan.fixes.filter((f) => !off.has(f.id)).flatMap((f) => f.edits), [plan, off]);
  const { value, error, busy } = useAsync(() => call('compare', [edits]), [edits]);
  const toggle = (id: string): void => setOff((s) => { const next = new Set(s); if (!next.delete(id)) next.add(id); return next; });
  return (
    <>
      <RiskSteps plan={plan} />
      <div className="plan-columns">
        <section>
          <h2>{plan.fixes.length} changes, best return for the effort first</h2>
          <p className="muted">Chosen from {plan.search.candidates} possible changes for {plan.search.paths} attack paths in {plan.search.rounds} rounds. The number is what a change adds to those before it. Untick one to see what happens without it.</p>
          <ol className="plan-list">
            {plan.fixes.map((f, i) => (
              <li key={f.id} className={off.has(f.id) ? 'is-off' : ''}>
                <input type="checkbox" checked={!off.has(f.id)} onChange={() => toggle(f.id)} aria-label={`Include: ${f.title}`} />
                <span className="num">{i + 1}</span>
                <FixCard fix={f} removes={(plan.fixes[i - 1]?.after ?? plan.before).total - f.after.total} />
              </li>
            ))}
          </ol>
          {plan.remaining.length > 0 && <><h2>Left for a decision</h2><ul className="remaining">{plan.remaining.map((r) => <li key={r.id}><SeverityLabel level={r.severity} score={r.score} /><div>{known.has(r.id) ? <a href={`#/findings/${r.id}`}>{r.title}</a> : <><b>{r.title}</b><p>What is left of a path that the changes above close in part: {r.summary}</p></>}<p className="muted">{r.reason}</p></div></li>)}</ul></>}
        </section>
        <aside className={busy ? 'is-busy' : ''}>{error && <Problem>{error}</Problem>}{value ? <ComparisonView value={value} /> : !error && <Working label="Comparing before and after" />}</aside>
      </div>
    </>
  );
}

/** Total risk after each change, as a step line. */
function RiskSteps({ plan }: { plan: Plan }) {
  const [at, setAt] = useState<number | null>(null);
  const totals = [plan.before.total, ...plan.fixes.map((f) => f.after.total)];
  const [w, h, left, bottom] = [1000, 210, 44, 26];
  const top = Math.ceil(Math.max(...totals) / 500) * 500 || 1;
  const x = (i: number): number => left + (i * (w - left - 60)) / Math.max(1, totals.length - 1);
  const y = (v: number): number => 14 + (1 - v / top) * (h - bottom - 14);
  const line = totals.map((v, i) => (i === 0 ? `M${x(0)} ${y(v)}` : `H${x(i)}V${y(v)}`)).join('');
  const last = totals.length - 1;
  const shown = at ?? null;
  const fix = shown ? plan.fixes[shown - 1] : undefined;
  return (
    <figure className="risk-steps">
      <figcaption>Total risk after each change</figcaption>
      <div className="chart">
        <svg viewBox={`0 0 ${w} ${h}`} role="img" aria-label={`Total risk falls from ${totals[0]} to ${totals[last]} over ${last} changes. The list below has every step.`}
          onPointerMove={(e) => { const box = e.currentTarget.getBoundingClientRect(); const px = ((e.clientX - box.left) / box.width) * w; setAt(Math.max(0, Math.min(last, Math.round(((px - left) / (w - left - 60)) * last)))); }} onPointerLeave={() => setAt(null)}>
          {Array.from({ length: top / 500 + 1 }, (_, i) => i * 500).map((v) => <g key={v}><path className={v ? 'grid' : 'axis'} d={`M${left} ${y(v)}H${w - 60}`} /><text className="tick" x={left - 8} y={y(v) + 4} textAnchor="end">{v.toLocaleString('en-US')}</text></g>)}
          {totals.map((_, i) => (i === 0 || (i % 3 === 0 && last - i > 1) || i === last) && <text key={i} className="tick" x={x(i)} y={h - 6} textAnchor="middle">{i === 0 ? 'now' : i}</text>)}
          <path className="area" d={`${line}V${y(0)}H${x(0)}z`} />
          <path className="line" d={line} />
          {shown !== null && <path className="crosshair" d={`M${x(shown)} 14V${y(0)}`} />}
          <circle className="dot" cx={x(shown ?? last)} cy={y(totals[shown ?? last] ?? 0)} r="5" />
          <text className="value" x={x(0) + 8} y={y(totals[0] ?? 0) - 8}>{totals[0]?.toLocaleString('en-US')}</text>
          <text className="value" x={x(last) + 12} y={y(totals[last] ?? 0) + 5}>{totals[last]?.toLocaleString('en-US')}</text>
        </svg>
        {shown !== null && <div className="tooltip" style={{ left: `${(x(shown) / w) * 100}%`, transform: `translateX(${shown > last / 2 ? '-100%' : '0'})` }}><b>{totals[shown]?.toLocaleString('en-US')}</b>{fix ? <span>{shown}. {fix.title}</span> : <span>Today</span>}</div>}
      </div>
    </figure>
  );
}
