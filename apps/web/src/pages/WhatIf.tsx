import { useMemo, useState } from 'react';
import type { Edit, PolicyDocument } from '@cloudgraph/engine';
import { call } from '../api.ts';
import type { PageProps } from '../App.tsx';
import type { EditablePolicy } from '../protocol.ts';
import { Combobox, Problem, useAsync, Working } from '../ui.tsx';
import { ComparisonView } from './Comparison.tsx';

type Mode = 'policy' | 'boundary' | 'attach' | 'delete';
const MODES: { id: Mode; label: string }[] = [{ id: 'policy', label: 'Edit a policy' }, { id: 'boundary', label: 'Remove a boundary' }, { id: 'attach', label: 'Attach a policy' }, { id: 'delete', label: 'Delete an identity' }];
const ADMIN = 'arn:aws:iam::aws:policy/AdministratorAccess';

export function WhatIf({ data }: PageProps) {
  const [staged, setStaged] = useState<{ label: string; edit: Edit }[]>([]);
  const [mode, setMode] = useState<Mode>('policy');
  const edits = useMemo(() => staged.map((s) => s.edit), [staged]);
  const { value, error, busy } = useAsync(edits.length ? () => call('compare', [edits]) : null, [edits]);
  const add = (label: string, edit: Edit): void => setStaged((s) => [...s.filter((x) => JSON.stringify([x.edit.op, 'policy' in x.edit && x.edit.policy, 'principal' in x.edit && x.edit.principal]) !== JSON.stringify([edit.op, 'policy' in edit && edit.policy, 'principal' in edit && edit.principal])), { label, edit }]);
  // First the identities that would get further without their boundary.
  const held = new Set(data.analysis.refutations.filter((r) => /boundary/i.test(r.layer)).map((r) => r.principal));
  const bounded = data.analysis.principals.filter((p) => p.boundary).sort((a, b) => Number(held.has(b.arn)) - Number(held.has(a.arn)));
  const people = data.analysis.principals.map((p) => ({ value: p.arn, label: p.name, hint: p.kind }));

  return (
    <div className="what-if">
      <h1>What if</h1>
      <p className="muted intro">Try a change on a copy of the environment before anyone makes it for real. The copy is analyzed in full, and compared with what you have now.</p>
      <div className="plan-columns">
        <section>
          <div className="segmented" role="group" aria-label="Kind of change">{MODES.map((m) => <button type="button" key={m.id} aria-pressed={mode === m.id} onClick={() => setMode(m.id)}>{m.label}</button>)}</div>
          {mode === 'policy' && <PolicyEditor policies={data.policies} onApply={(p, document) => add(`Edit ${p.name} (${p.owner})`, { op: 'set-document', policy: p.id, document })} />}
          {mode === 'boundary' && <Pick key="b" label="Identity with a boundary" button="Remove the boundary" options={bounded.map((p) => ({ value: p.arn, label: p.name, hint: p.boundary?.split('/').pop() ?? '' }))} onPick={(arn, name) => add(`Remove the boundary of ${name}`, { op: 'set-boundary', principal: arn, boundary: null })} />}
          {mode === 'delete' && <Pick key="d" label="Identity" button="Delete it" options={people} onPick={(arn, name) => add(`Delete ${name}`, { op: 'delete-principal', principal: arn })} />}
          {mode === 'attach' && <Attach people={people} policies={[{ value: ADMIN, label: 'AdministratorAccess', hint: 'managed by AWS' }, ...data.policies.filter((p) => p.kind === 'managed policy').map((p) => ({ value: p.id, label: p.name, hint: p.owner }))]} onAttach={(principal, who, policy, name) => add(`Attach ${name} to ${who}`, { op: 'attach', principal, policy })} />}
          {staged.length > 0 && <><h2>Changes to try</h2><ul className="staged">{staged.map((s, i) => <li key={i}>{s.label}<button type="button" className="quiet" onClick={() => setStaged(staged.filter((_, j) => j !== i))}>Undo</button></li>)}</ul></>}
        </section>
        <aside className={busy && value ? 'is-busy' : ''}>
          {error && <Problem>{error}</Problem>}
          {value ? <ComparisonView value={value} /> : busy ? <Working label="Analyzing the changed environment" /> : !error && <p className="placeholder">Make a change to see what it does to every identity, not only to the one you edit.</p>}
        </aside>
      </div>
    </div>
  );
}

function PolicyEditor({ policies, onApply }: { policies: EditablePolicy[]; onApply(policy: EditablePolicy, document: PolicyDocument): void }) {
  const [id, setId] = useState(() => policies.find((p) => p.kind === 'service control policy' && !/fullaws/i.test(p.name))?.id ?? policies[0]?.id ?? '');
  const policy = policies.find((p) => p.id === id);
  const original = policy ? JSON.stringify(policy.document, null, 2) : '';
  const [text, setText] = useState<string | null>(null);
  const current = text ?? original;
  const problem = useMemo(() => check(current), [current]);
  return (
    <>
      <Combobox label="Policy" options={policies.map((p) => ({ value: p.id, label: `${p.owner}: ${p.name}`, hint: p.kind }))} value={id} onChange={(v) => { if (policies.some((p) => p.id === v)) { setId(v); setText(null); } }} />
      <div className="field"><label htmlFor="policy-text">Document</label><textarea id="policy-text" className="mono" spellCheck={false} rows={18} value={current} onChange={(e) => setText(e.target.value)} aria-invalid={problem !== null} aria-describedby="policy-problem" /></div>
      <p id="policy-problem" className="field-problem" role="status">{problem}</p>
      <div className="buttons">
        <button type="button" className="primary" disabled={!policy || problem !== null || current === original} onClick={() => policy && onApply(policy, JSON.parse(current) as PolicyDocument)}>See the effect</button>
        {text !== null && text !== original && <button type="button" className="quiet" onClick={() => setText(null)}>Start over</button>}
      </div>
    </>
  );
}

/** Finds the mistakes that would otherwise turn into a misleading result. */
function check(text: string): string | null {
  let document: unknown;
  try {
    document = JSON.parse(text);
  } catch (error) {
    return `Not valid JSON: ${(error as Error).message}`;
  }
  const statements = (document as { Statement?: unknown } | null)?.Statement;
  if (!statements || typeof statements !== 'object') return 'A policy needs a Statement.';
  for (const [i, s] of (Array.isArray(statements) ? statements : [statements]).entries()) {
    const at = `Statement ${i + 1}`;
    if (typeof s !== 'object' || s === null) return `${at} is not an object.`;
    if (s.Effect !== 'Allow' && s.Effect !== 'Deny') return `${at}: Effect must be "Allow" or "Deny".`;
    if (!s.Action && !s.NotAction) return `${at} needs an Action or a NotAction.`;
    for (const key of ['Action', 'NotAction', 'Resource', 'NotResource']) {
      const list = s[key] === undefined ? [] : Array.isArray(s[key]) ? s[key] : [s[key]];
      if (list.some((x: unknown) => typeof x !== 'string')) return `${at}: ${key} must be a string or a list of strings.`;
    }
    if (s.Condition !== undefined && (typeof s.Condition !== 'object' || s.Condition === null || Object.values(s.Condition).some((b) => typeof b !== 'object' || b === null))) return `${at}: Condition must map operators to keys and values.`;
  }
  return null;
}

function Pick({ label, button, options, onPick }: { label: string; button: string; options: { value: string; label: string; hint: string }[]; onPick(value: string, name: string): void }) {
  const [id, setId] = useState(options[0]?.value ?? '');
  const chosen = options.find((o) => o.value === id);
  if (!options.length) return <p className="muted">There is none in this environment.</p>;
  return <><Combobox label={label} options={options} value={id} onChange={setId} /><div className="buttons"><button type="button" className="primary" disabled={!chosen} onClick={() => chosen && onPick(chosen.value, chosen.label)}>{button}</button></div></>;
}

function Attach({ people, policies, onAttach }: { people: { value: string; label: string; hint: string }[]; policies: { value: string; label: string; hint: string }[]; onAttach(principal: string, who: string, policy: string, name: string): void }) {
  const [who, setWho] = useState(people[0]?.value ?? '');
  const [policy, setPolicy] = useState(policies[0]?.value ?? '');
  const [a, b] = [people.find((o) => o.value === who), policies.find((o) => o.value === policy)];
  return <><Combobox label="Identity" options={people} value={who} onChange={setWho} /><Combobox label="Policy" options={policies} value={policy} onChange={setPolicy} /><div className="buttons"><button type="button" className="primary" disabled={!a || !b} onClick={() => a && b && onAttach(a.value, a.label, b.value, b.label)}>Attach</button></div></>;
}
