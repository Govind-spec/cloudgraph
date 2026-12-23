import { useState } from 'react';
import type { Finding, PlannedFix, Refutation } from '@cloudgraph/engine';
import { call } from '../api.ts';
import type { PageProps } from '../App.tsx';
import type { Loaded } from '../protocol.ts';
import { Commands, PathLine, PolicyDiff, Problem, ScoreBreakdown, SeverityLabel, StatementBlock, useAsync, Working } from '../ui.tsx';
import { fullPath, goalLabel } from './Overview.tsx';

export function Findings({ data, route, go }: PageProps) {
  const contained = route[0] === 'contained';
  const [text, setText] = useState('');
  const [covered, setCovered] = useState(false);
  const needle = text.trim().toLowerCase();
  const findings = data.analysis.findings.filter((f) => (covered || !f.coveredBy || f.id === route[0]) && (!needle || `${f.title} ${f.rule} ${data.rules[f.rule].title}`.toLowerCase().includes(needle)));
  const refutations = data.analysis.refutations.filter((r) => !needle || `${r.claim} ${r.reason}`.toLowerCase().includes(needle));
  const finding = contained ? undefined : (data.analysis.findings.find((f) => f.id === route[0]) ?? findings[0]);
  const refutation = contained ? (refutations.find((r) => r.id === route[1]) ?? refutations[0]) : undefined;
  const hidden = data.analysis.findings.filter((f) => f.coveredBy).length;

  return (
    <div className="split">
      <aside className="list">
        <div className="tabs" role="tablist" aria-label="Kind of result">
          <button type="button" role="tab" aria-selected={!contained} onClick={() => go('findings')}>Findings</button>
          <button type="button" role="tab" aria-selected={contained} onClick={() => go('findings/contained')}>Contained</button>
        </div>
        <input type="search" aria-label="Filter the list" placeholder="Filter by name or rule" value={text} onChange={(e) => setText(e.target.value)} />
        <ul>
          {contained
            ? refutations.map((r) => <li key={r.id}><a href={`#/findings/contained/${r.id}`} aria-current={r === refutation ? 'true' : undefined}><small>{r.layer}</small><span>{r.claim}</span></a></li>)
            : findings.map((f) => <li key={f.id}><a href={`#/findings/${f.id}`} aria-current={f === finding ? 'true' : undefined}><SeverityLabel level={f.risk.severity} score={f.risk.score} /><span>{f.title}</span></a></li>)}
        </ul>
        {(contained ? refutations : findings).length === 0 && <p className="muted">{needle ? 'Nothing matches the filter.' : 'Nothing to report.'}</p>}
        {!contained && hidden > 0 && <label className="toggle"><input type="checkbox" checked={covered} onChange={(e) => setCovered(e.target.checked)} />Also show {hidden} that another finding covers</label>}
      </aside>
      {finding && <FindingDetail key={finding.id} finding={finding} data={data} />}
      {refutation && <RefutationDetail refutation={refutation} />}
    </div>
  );
}

function FindingDetail({ finding: f, data }: { finding: Finding; data: Loaded }) {
  const rule = data.rules[f.rule];
  const cover = data.analysis.findings.find((x) => x.id === f.coveredBy);
  const goal = goalLabel(f, data);
  const steps = fullPath(f);
  return (
    <article className="detail">
      <header>
        <SeverityLabel level={f.risk.severity} score={f.risk.score} />
        <h1>{f.title}</h1>
        <p>{f.summary}</p>
        {cover && <p className="note">These identities already are on a worse path: <a href={`#/findings/${cover.id}`}>{cover.title}</a>.</p>}
      </header>

      {steps.length > 0 && (
        <section>
          <header><h2>The path</h2><a href={`#/graph/${f.id}`}>Show in graph</a></header>
          <PathLine steps={steps} {...(goal ? { goal } : {})} detail />
          {f.alternatives.length > 0 && <p className="muted">The same result is possible with: {f.alternatives.map((a) => a.name.toLowerCase()).join(', ')}.</p>}
        </section>
      )}

      {f.steps.length === 0 && f.evidence.length > 0 && <section><h2>What causes it</h2>{f.evidence.slice(0, 6).map((e, i) => <StatementBlock key={i} view={e} />)}</section>}
      {f.facts.length > 0 && <dl className="facts">{f.facts.map((x) => <div key={x.label}><dt>{x.label}</dt><dd>{x.value}</dd></div>)}</dl>}

      <section><h2>Why it scores {f.risk.score}</h2><ScoreBreakdown finding={f} /></section>

      {f.entryPoints.length > 1 && (
        <section>
          <h2>Who can start here</h2>
          <table className="plain"><thead><tr><th>Identity</th><th>Exposure</th><th className="num">Score</th></tr></thead>
            <tbody>{f.entryPoints.map((e) => <tr key={e.id}><td>{e.name}</td><td>{e.exposure.label}</td><td className="num">{e.score}</td></tr>)}</tbody></table>
        </section>
      )}

      <Options finding={f} />

      <section className="about"><h2>{f.rule}: {rule.title}</h2><p>{rule.description}</p>{rule.references.map((r) => <a key={r.url} href={r.url} target="_blank" rel="noreferrer">{r.label}</a>)}</section>
    </article>
  );
}

/** Every option has been tried on a copy of the environment, so its effect is a result and not an estimate. */
function Options({ finding }: { finding: Finding }) {
  const { value, error, busy } = useAsync(() => call('options', [finding.id]), [finding.id]);
  return (
    <section>
      <h2>Ways to fix it</h2>
      <p>{finding.recommendation}</p>
      {busy && <Working label="Trying each change on a copy of the environment" />}
      {error && <Problem>{error}</Problem>}
      {value && value.length > 0 && <ol className="options">{value.map((o) => <li key={o.id}><FixCard fix={o} solves={o.solves} /></li>)}</ol>}
      {value?.length === 0 && <p className="muted">No single change to a policy resolves this. See the recommendation above.</p>}
    </section>
  );
}

export function FixCard({ fix, solves, removes }: { fix: PlannedFix; solves?: boolean; removes?: number }) {
  return (
    <details className="fix">
      <summary>
        <b>{fix.title}</b>
        {removes !== undefined && removes > 0 && <span className="removes">−{removes.toLocaleString('en-US')} risk</span>}
        <span className="tags">
          {solves === true && <span className="tag tag-good">resolves it</span>}
          {solves === false && <span className="tag">reduces it, another route remains</span>}
          {fix.breaks.length > 0 && <span className="tag tag-bad">breaks {fix.breaks.length} {fix.breaks.length === 1 ? 'thing' : 'things'} in use</span>}
          {fix.unverified && <span className="tag">confirm with the owner</span>}
        </span>
      </summary>
      <p>{fix.rationale}</p>
      {fix.breaks.length > 0 && <><h4>Would stop working</h4><ul>{fix.breaks.map((b, i) => <li key={i}><code>{b.action}</code>{b.resource && <> on <code className="arn">{b.resource}</code></>}, last used {b.lastUsed.slice(0, 10)}</li>)}</ul></>}
      {fix.mayBreak.length > 0 && <><h4>Goes away, and may be in use</h4><p className="muted">AWS does not record whether these permissions were used, or where.</p><ul>{fix.mayBreak.map((b, i) => <li key={i}><code>{b.action}</code>{b.resource && <> on <code className="arn">{b.resource}</code></>}</li>)}</ul></>}
      {fix.resolves.length > 0 && <><h4>Resolves</h4><ul>{fix.resolves.map((r) => <li key={r.id}>{r.title}</li>)}</ul></>}
      {fix.changes.map((c, i) => (
        <div className="change" key={i}>
          <h4>{c.title}</h4>
          {(c.before || c.after) && <PolicyDiff before={c.before} after={c.after} />}
          <Commands lines={c.commands} />
        </div>
      ))}
    </details>
  );
}

function RefutationDetail({ refutation: r }: { refutation: Refutation }) {
  return (
    <article className="detail">
      <header><span className="severity contained"><svg viewBox="0 0 14 14" width="12" height="12" aria-hidden="true"><path d="M2 7.5 5.5 11 12 3.5" /></svg>Contained</span><h1>{r.claim}</h1></header>
      <section><h2>Why it does not work</h2><p>{r.reason}</p></section>
      <dl className="facts"><div><dt>Control that holds</dt><dd>{r.layer}</dd></div><div><dt>What it would have been</dt><dd>{r.techniqueName}</dd></div></dl>
      {r.blockers.length > 0 && <section><h2>The statement that stops it</h2>{r.blockers.map((b, i) => <StatementBlock key={i} view={b} />)}</section>}
      <p className="note">If this control is ever removed or loosened, the finding becomes real. Try it under <a href="#/what-if">What if</a>.</p>
    </article>
  );
}
