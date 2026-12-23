import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import type { CheckView, Finding, GraphNode, PolicyDocument, Requirement, Severity, StatementView, StepView } from '@cloudgraph/engine';

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low'];
const LABEL: Record<Severity, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };

/** Severity is always shown as a shape and a word. Color only repeats it. */
export function SeverityMark({ level }: { level: Severity }) {
  const shape = {
    critical: <path d="M4.6 1h4.8L13 4.6v4.8L9.4 13H4.6L1 9.4V4.6z" />,
    high: <path d="M7 1.6 13.2 12.4H.8z" />,
    medium: <path d="M7 1l6 6-6 6-6-6z" />,
    low: <circle cx="7" cy="7" r="5" />,
    info: <circle cx="7" cy="7" r="4" />,
  }[level];
  return <svg className={`mark mark-${level}`} viewBox="0 0 14 14" width="12" height="12" aria-hidden="true">{shape}</svg>;
}

export const SeverityLabel = ({ level, score }: { level: Severity; score?: number }) => (
  <span className="severity"><SeverityMark level={level} />{LABEL[level]}{score !== undefined && <b>{score}</b>}</span>
);

/** One shape per kind of node, the same in lists, paths and the graph. */
export function Glyph({ kind, size = 16 }: { kind: GraphNode['kind'] | 'goal' | 'rise'; size?: number }) {
  return <svg className={`glyph glyph-${kind}`} viewBox="-8 -8 16 16" width={size} height={size} aria-hidden="true"><GlyphShape kind={kind} /></svg>;
}
export function GlyphShape({ kind }: { kind: GraphNode['kind'] | 'goal' | 'rise' }) {
  switch (kind) {
    case 'outsider': return <><circle r="6" /><path d="M-6 0H6M0-6c3.4 3.4 3.4 8.6 0 12M0-6c-3.4 3.4-3.4 8.6 0 12" /></>;
    case 'user': return <><circle cy="-2.6" r="2.9" /><path d="M-5.5 6c0-3.2 2.5-4.8 5.5-4.8S5.5 2.8 5.5 6z" /></>;
    case 'role': return <><rect x="-5.5" y="-5.5" width="11" height="11" rx="2.5" /><path d="M-2.5 0h5M0-2.5v5" /></>;
    case 'workload': return <path d="M0-6.2 5.4-3.1v6.2L0 6.2-5.4 3.1v-6.2zM-5.2-3 0 0l5.2-3M0 0v6" />;
    case 'data': return <><ellipse cy="-3.8" rx="5.2" ry="2.2" /><path d="M-5.2-3.8v7.6C-5.2 5-2.9 6 0 6s5.2-1 5.2-2.2v-7.6" /></>;
    case 'rise': return <path className="solid" d="M0-6 5.5.5H2.2V6h-4.4V.5h-3.3z" />;
    case 'goal': return <path className="solid" d="M0-6.5 1.9-2.2 6.5-1.8 3 1.2 4.1 5.8 0 3.3-4.1 5.8-3 1.2-6.5-1.8-1.9-2.2z" />;
  }
}

/** What kind of thing an ARN or outsider id stands for. */
export function kindOf(id: string): GraphNode['kind'] {
  if (id.startsWith('external:')) return 'outsider';
  if (/^arn:aws:iam::\d*:user\//.test(id)) return 'user';
  if (/^arn:aws:(iam|sts):/.test(id)) return 'role';
  return /^arn:aws:(s3|dynamodb|secretsmanager|sqs|rds|ssm|kms)/.test(id) ? 'data' : 'workload';
}

// -------------------------------------------------------------------- attack paths

interface Station { key: string; kind: GraphNode['kind'] | 'goal'; name: string; note?: string }

/**
 * An attack path, drawn like a transit line. A hollow stretch is access that was granted on purpose; a solid one is
 * where the attacker gains something nobody meant to give.
 */
export function PathLine({ steps, goal, detail = false }: { steps: StepView[]; goal?: string; detail?: boolean }) {
  const parts: ReactNode[] = [];
  let at = '';
  const station = (s: Station): void => {
    parts.push(<li className="station" key={s.key}><Glyph kind={s.kind} size={18} /><span><b>{s.name}</b>{s.note && <small>{s.note}</small>}</span></li>);
  };
  steps.forEach((step, i) => {
    if (step.actor !== at) station({ key: `a${i}`, kind: kindOf(step.actor), name: step.actorName, ...(i > 0 ? { note: 'continues with what the steps so far have changed' } : {}) });
    parts.push(
      <li className={`leg ${step.sanctioned ? 'leg-granted' : 'leg-gained'}`} key={`s${i}`}>
        <div className="leg-label"><span className="leg-name">{step.name}</span>{step.sanctioned && <small>granted on purpose</small>}</div>
        {detail && <StepEvidence step={step} />}
      </li>,
    );
    const self = step.target === step.actor;
    const last = i === steps.length - 1;
    if (!(last && goal && self)) station({ key: `t${i}`, kind: kindOf(step.target), name: step.targetName, ...(self ? { note: step.gain } : {}) });
    at = step.target;
  });
  if (goal) parts.push(<li className="leg leg-gained leg-end" key="end" aria-hidden="true" />, <li className="station station-goal" key="goal"><Glyph kind="goal" size={18} /><span><b>{goal}</b></span></li>);
  return <ol className={`path ${detail ? 'path-detail' : ''}`}>{parts}</ol>;
}

const techniqueUrl = (id: string): string => `https://github.com/DataDog/pathfinding.cloud/blob/main/data/paths/aws/${id.replace(/-\d+$/, '')}/${id}.yaml`;

function StepEvidence({ step }: { step: StepView }) {
  return (
    <div className="evidence">
      {step.checks.map((c, i) => <CheckLine key={i} check={c} />)}
      <p className="advice">{step.advice}{step.reference.length > 0 && <> <a href={techniqueUrl(step.reference[0] as string)} target="_blank" rel="noreferrer">Technique {step.reference[0]} in the pathfinding.cloud catalog</a></>}</p>
    </div>
  );
}

export function CheckLine({ check }: { check: CheckView }) {
  return (
    <details className="check">
      <summary><code>{check.action}</code><span className="muted"> on </span><code className="arn">{check.resource}</code>{check.verdict === 'conditional' && <span className="tag">if conditions are met</span>}</summary>
      {check.requirements.length > 0 && <ul className="requirements">{check.requirements.map((r) => <li key={r.key}><RequirementText requirement={r} /></li>)}</ul>}
      {check.grants.length ? check.grants.map((g, i) => <StatementBlock key={i} view={g} />) : <p className="muted">Allowed by default within the account.</p>}
    </details>
  );
}

export const RequirementText = ({ requirement: r }: { requirement: Requirement }) => (
  <><code>{r.key}</code> {r.value === null ? 'must be absent' : <>must be <code>{r.value}</code></>}{r.control === 'caller' && <span className="muted"> (the caller chooses this)</span>}</>
);

const LAYER: Record<StatementView['layer'], string> = { identity: 'Identity policy', resource: 'Resource policy', boundary: 'Permissions boundary', scp: 'Service control policy', rcp: 'Resource control policy' };
export const StatementBlock = ({ view }: { view: StatementView }) => (
  <figure className="statement">
    <figcaption>{view.policyKind === 'trust' ? 'Trust policy' : LAYER[view.layer]} <b>{view.policyName}</b>{view.sid && <>, statement <b>{view.sid}</b></>}{view.target && <> on {view.target}</>}</figcaption>
    <pre>{JSON.stringify(view.statement, null, 2)}</pre>
  </figure>
);

// -------------------------------------------------------------------- score

/** Shows how a score comes about, factor by factor, on one 0 to 100 scale. */
export function ScoreBreakdown({ finding }: { finding: Finding }) {
  let running = 0;
  const rows = finding.risk.factors.map((f) => {
    const from = running;
    running += f.points;
    return { ...f, from: Math.min(from, running), width: Math.abs(f.points), end: running };
  });
  return (
    <table className="waterfall">
      <caption className="sr-only">How the score is calculated</caption>
      <tbody>
        {rows.map((r, i) => (
          <tr key={i} title={`${r.label}: ${r.kind === 'impact' ? `${r.value} points` : `× ${r.value.toFixed(2)}, ${r.points > 0 ? '+' : '−'}${Math.abs(r.points).toFixed(1)} points`}`}>
            <th scope="row">{r.label}</th>
            <td className="bar-cell"><span className={r.kind === 'impact' ? 'bar bar-base' : r.points > 0 ? 'bar bar-up' : 'bar bar-down'} style={{ left: `${r.from}%`, width: `${Math.max(r.width, 0.5)}%` }} /></td>
            <td className="num">{r.kind === 'impact' ? r.value : `×${Number(r.value.toFixed(2))}`}</td>
          </tr>
        ))}
        <tr className="total"><th scope="row">Score</th><td className="bar-cell"><span className={`bar bar-${finding.risk.severity}`} style={{ left: 0, width: `${finding.risk.score}%` }} /></td><td className="num">{finding.risk.score}</td></tr>
      </tbody>
    </table>
  );
}

// -------------------------------------------------------------------- policies

interface Line { type: ' ' | '+' | '-'; text: string }

/** Longest common subsequence over lines. Policies are small, so the quadratic table is fine. */
export function diffLines(before: string, after: string): Line[] {
  const a = before ? before.split('\n') : [];
  const b = after ? after.split('\n') : [];
  const table = Array.from({ length: a.length + 1 }, () => new Uint16Array(b.length + 1));
  const at = (i: number, j: number): number => table[i]?.[j] ?? 0;
  for (let i = a.length - 1; i >= 0; i--) for (let j = b.length - 1; j >= 0; j--) (table[i] as Uint16Array)[j] = a[i] === b[j] ? at(i + 1, j + 1) + 1 : Math.max(at(i + 1, j), at(i, j + 1));
  const out: Line[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i] === b[j]) out.push({ type: ' ', text: a[i++] as string }), j++;
    else if (i < a.length && (j >= b.length || at(i + 1, j) >= at(i, j + 1))) out.push({ type: '-', text: a[i++] as string });
    else out.push({ type: '+', text: b[j++] as string });
  }
  return out;
}

export function PolicyDiff({ before, after }: { before: PolicyDocument | null; after: PolicyDocument | null }) {
  const text = (d: PolicyDocument | null): string => (d ? JSON.stringify(d, null, 2) : '');
  return (
    <pre className="diff">
      {diffLines(text(before), text(after)).map((l, i) => <span key={i} className={l.type === '+' ? 'added' : l.type === '-' ? 'removed' : ''}>{l.type} {l.text}{'\n'}</span>)}
    </pre>
  );
}

export function Commands({ lines }: { lines: string[] }) {
  const [copied, setCopied] = useState(false);
  const text = lines.join('\n');
  return (
    <div className="commands">
      <pre>{text}</pre>
      <button type="button" className="quiet" onClick={() => void navigator.clipboard.writeText(text).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1500); })}>{copied ? 'Copied' : 'Copy'}</button>
    </div>
  );
}

// -------------------------------------------------------------------- inputs

export interface Option { value: string; label: string; hint?: string }

/** A text field with suggestions. Free text stays possible, because an ARN does not have to exist to be asked about. */
export function Combobox({ label, options, value, onChange, placeholder, mono }: { label: string; options: Option[]; value: string; onChange(value: string): void; placeholder?: string; mono?: boolean }) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const [text, setText] = useState<string | null>(null);
  const [cursor, setCursor] = useState(0);
  const list = useRef<HTMLUListElement>(null);
  const shown = text ?? options.find((o) => o.value === value)?.label ?? value;
  const needle = (text ?? '').toLowerCase();
  const matches = options.filter((o) => !needle || o.label.toLowerCase().includes(needle) || o.value.toLowerCase().includes(needle) || o.hint?.toLowerCase().includes(needle)).slice(0, 60);
  useEffect(() => { list.current?.children[cursor]?.scrollIntoView({ block: 'nearest' }); }, [cursor]);
  const choose = (v: string): void => { onChange(v); setText(null); setOpen(false); };
  return (
    <div className="field combobox">
      <label htmlFor={id}>{label}</label>
      <input
        id={id} role="combobox" aria-expanded={open && matches.length > 0} aria-controls={`${id}-list`} aria-autocomplete="list" aria-activedescendant={open && matches[cursor] ? `${id}-${cursor}` : undefined}
        autoComplete="off" spellCheck={false} className={mono ? 'mono' : ''} placeholder={placeholder} value={shown}
        onFocus={(e) => { setOpen(true); setCursor(0); e.target.select(); }}
        onBlur={() => { if (text !== null) choose(options.find((o) => o.label === text)?.value ?? text.trim()); setOpen(false); }}
        onChange={(e) => { setText(e.target.value); setOpen(true); setCursor(0); }}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); setOpen(true); setCursor((c) => Math.max(0, Math.min(matches.length - 1, c + (e.key === 'ArrowDown' ? 1 : -1)))); }
          else if (e.key === 'Enter' && open && matches[cursor]) { e.preventDefault(); choose(matches[cursor].value); }
          else if (e.key === 'Escape') { setText(null); setOpen(false); }
        }}
      />
      {open && matches.length > 0 && (
        <ul id={`${id}-list`} role="listbox" aria-label={label} ref={list}>
          {matches.map((o, i) => (
            <li key={o.value} id={`${id}-${i}`} role="option" aria-selected={i === cursor} onMouseDown={(e) => { e.preventDefault(); choose(o.value); }}>
              <span className={mono ? 'mono' : ''}>{o.label}</span>{o.hint && <small>{o.hint}</small>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export const Working = ({ label }: { label: string }) => <p className="working" role="status"><span className="spinner" aria-hidden="true" />{label}</p>;
export const Problem = ({ children }: { children: ReactNode }) => <p className="problem" role="alert">{children}</p>;

/** Turns a promise into state, and ignores the answer when the question has changed in the meantime. */
export function useAsync<T>(run: (() => Promise<T>) | null, deps: unknown[]): { value: T | null; error: string | null; busy: boolean } {
  const [state, setState] = useState<{ value: T | null; error: string | null; busy: boolean }>({ value: null, error: null, busy: run !== null });
  useEffect(() => {
    if (!run) return setState({ value: null, error: null, busy: false });
    let live = true;
    setState((s) => ({ ...s, error: null, busy: true }));
    run().then((value) => live && setState({ value, error: null, busy: false }), (e: Error) => live && setState({ value: null, error: e.message, busy: false }));
    return () => { live = false; };
    // The caller lists what the question depends on.
  }, deps);
  return state;
}
