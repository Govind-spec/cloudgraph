import type { Comparison, Finding, RiskLevel } from '@cloudgraph/engine';
import { SEVERITIES, SeverityLabel, SeverityMark } from '../ui.tsx';

const VERDICT: Record<Comparison['verdict'], string> = { safer: 'Safer', riskier: 'Riskier', mixed: 'Some risk goes, some arrives', neutral: 'No change in risk', unclear: 'Unclear, because the new state is incomplete' };

export function ComparisonView({ value: c }: { value: Comparison }) {
  const gained = c.reach.filter((r) => r.change === 'gained');
  const lost = c.reach.filter((r) => r.change === 'lost');
  return (
    <div className="comparison" aria-live="polite">
      <h2 className={`verdict-${c.verdict}`}>{VERDICT[c.verdict]}</h2>
      <BeforeAfter before={c.before} after={c.after} />
      {c.incomplete.length > 0 && <div className="note note-bad"><b>Missing after the change</b><ul>{c.incomplete.map((w) => <li key={w}>{w}</li>)}</ul></div>}
      <Broken items={c.broken.filter((b) => b.certain)} />
      <MayBreak items={c.broken.filter((b) => !b.certain)} />
      <Group title="New findings" items={c.findings.introduced} open />
      <Group title="Same goal, by another route" items={c.findings.rerouted.map((r) => r.finding)} open />
      {gained.length > 0 && <Reach title="Newly within reach" items={gained} />}
      <Group title="Fixed" items={c.findings.fixed} />
      {lost.length > 0 && <Reach title="No longer within reach" items={lost} />}
      {c.permissions.length > 0 && (
        <details><summary>Granted actions of {c.permissions.length} {c.permissions.length === 1 ? 'identity' : 'identities'}</summary>
          <table className="plain"><thead><tr><th>Identity</th><th className="num">Before</th><th className="num">After</th></tr></thead><tbody>{c.permissions.map((p) => <tr key={p.principal}><td>{p.name}</td><td className="num">{p.before.toLocaleString('en-US')}</td><td className="num">{p.after.toLocaleString('en-US')}</td></tr>)}</tbody></table></details>
      )}
      {c.access.length > 0 && (
        <details><summary>Direct access to data: {c.access.length} {c.access.length === 1 ? 'change' : 'changes'}</summary>
          <table className="plain"><thead><tr><th>Identity</th><th>Data</th><th>Before</th><th>After</th></tr></thead><tbody>{c.access.map((a) => <tr key={`${a.principal} ${a.resource}`}><td>{a.principalName}</td><td>{a.resourceName}</td><td>{a.before}</td><td>{a.after}</td></tr>)}</tbody></table></details>
      )}
    </div>
  );
}

export function BeforeAfter({ before, after }: { before: RiskLevel; after: RiskLevel }) {
  const rows: { label: React.ReactNode; key: string; was: number; is: number }[] = [
    { key: 'total', label: 'Total risk', was: before.total, is: after.total },
    { key: 'exposed', label: 'Identities with an unintended path', was: before.exposed, is: after.exposed },
    ...SEVERITIES.map((s) => ({ key: s, label: <><SeverityMark level={s} /> {s[0]?.toUpperCase()}{s.slice(1)} findings</>, was: before.counts[s], is: after.counts[s] })),
  ];
  return (
    <table className="before-after">
      <thead><tr><th><span className="sr-only">Measure</span></th><th className="num">Before</th><th className="num">After</th><th className="num">Change</th></tr></thead>
      <tbody>{rows.map((r) => <tr key={r.key}><th scope="row">{r.label}</th><td className="num">{r.was.toLocaleString('en-US')}</td><td className="num"><b>{r.is.toLocaleString('en-US')}</b></td><td className={`num ${r.is < r.was ? 'better' : r.is > r.was ? 'worse' : 'muted'}`}>{r.is === r.was ? '–' : `${r.is < r.was ? '−' : '+'}${Math.abs(r.is - r.was).toLocaleString('en-US')}`}</td></tr>)}</tbody>
    </table>
  );
}

const Broken = ({ items }: { items: Comparison['broken'] }) =>
  items.length === 0 ? <p className="note note-good">Nothing in the recorded activity would stop working.</p> : (
    <div className="note note-bad"><b>{items.length} recorded {items.length === 1 ? 'use' : 'uses'} would be denied</b>
      <ul>{items.map((b, i) => <li key={i}><code>{b.action}</code>{b.resource && <> on <code className="arn">{b.resource}</code></>} by <code className="arn">{b.principal}</code>, last used {b.lastUsed.slice(0, 10)}</li>)}</ul></div>
  );

const MayBreak = ({ items }: { items: Comparison['broken'] }) =>
  items.length === 0 ? null : (
    <details><summary>{items.length} lost {items.length === 1 ? 'permission' : 'permissions'} may be in use, AWS does not record it</summary>
      <ul>{items.map((b, i) => <li key={i}><code>{b.action}</code> by <code className="arn">{b.principal}</code></li>)}</ul></details>
  );

function Group({ title, items, open = false }: { title: string; items: Finding[]; open?: boolean }) {
  if (!items.length) return null;
  return <details open={open}><summary>{title}: {items.length}</summary><ul className="short-list">{items.map((f) => <li key={f.id}><SeverityLabel level={f.risk.severity} score={f.risk.score} /><span>{f.title}</span></li>)}</ul></details>;
}

const Reach = ({ title, items }: { title: string; items: Comparison['reach'] }) => (
  <details><summary>{title}: {items.length}</summary><ul>{items.map((r) => <li key={`${r.subject} ${r.goal} ${r.type}`}>{r.name} → {r.type === 'admin' ? 'administrator of ' : ''}{r.goalName}</li>)}</ul></details>
);
