import type { Finding } from '@cloudgraph/engine';
import type { PageProps } from '../App.tsx';
import type { Loaded } from '../protocol.ts';
import { kindOf, PathLine, SEVERITIES, SeverityLabel, SeverityMark } from '../ui.tsx';

export const goalLabel = (f: Finding, data: Loaded): string | undefined => {
  if (!f.goal) return undefined;
  if (f.goal.type === 'data') return undefined;
  const { account } = f.goal;
  return `Administrator of ${data.analysis.accounts.find((a) => a.id === account)?.name ?? account}`;
};

/** The path from the most exposed starting point, including the steps that were granted on purpose. */
export const fullPath = (f: Finding): Finding['steps'] => [...(f.entryPoints[0]?.lead ?? []), ...f.steps];

const count = (n: number, one: string, many = `${one}s`): string => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;

/** Never sounds better than the worst finding: exposed data and trust in outsiders are not escalation paths, but they matter. */
function Headline({ data: { level } }: { data: Loaded }) {
  const { exposed, counts } = level;
  if (exposed > 0) return <><strong>{exposed}</strong> {exposed === 1 ? 'identity has' : 'identities have'} a way to access nobody gave {exposed === 1 ? 'it' : 'them'}.</>;
  const serious = counts.critical + counts.high + counts.medium;
  if (serious > 0) return <>No identity can escalate, but <strong>{serious}</strong> {serious === 1 ? 'weakness needs' : 'weaknesses need'} fixing.</>;
  if (counts.low > 0) return <>No identity can escalate. {counts.low} minor {counts.low === 1 ? 'weakness remains' : 'weaknesses remain'}.</>;
  return <>No unintended access found.</>;
}

export function Overview({ data }: PageProps) {
  const { analysis, level } = data;
  const { stats } = analysis;
  const open = analysis.findings.filter((f) => !f.coveredBy);
  const top = open.find((f) => f.steps.length > 0) ?? open.find((f) => f.risk.severity !== 'low' && f.risk.severity !== 'info');
  return (
    <>
      <section className="lede">
        <p className="context">{analysis.name}, as of {new Date(analysis.asOf).toLocaleDateString('en-US', { dateStyle: 'long', timeZone: 'UTC' })}</p>
        <h1><Headline data={data} /></h1>
        <p>CloudGraph evaluated {count(stats.evaluations, 'request')} against {count(stats.policies, 'policy', 'policies')} to find out what {count(stats.principals, 'identity', 'identities')} can turn their permissions into, across {count(analysis.accounts.length, 'account')}.</p>
        <ul className="tally">
          {SEVERITIES.map((s) => <li key={s}><a href={`#/findings`}><SeverityMark level={s} /><b>{level.counts[s]}</b> {s}</a></li>)}
          <li><a href="#/findings/contained"><b>{analysis.refutations.length}</b> look-alikes contained</a></li>
        </ul>
      </section>

      {top && (
        <section className="panel worst">
          <header><h2>{top.steps.length ? 'Most urgent path' : top.title}</h2><SeverityLabel level={top.risk.severity} score={top.risk.score} /></header>
          {top.steps.length > 0 ? <PathLine steps={fullPath(top)} {...(goalLabel(top, data) ? { goal: goalLabel(top, data) as string } : {})} /> : <p>{top.summary}</p>}
          <footer><a href={`#/findings/${top.id}`}>See the evidence</a>{top.steps.length > 0 && <a href={`#/graph/${top.id}`}>Show it in the graph</a>}<a href="#/fix">Work out how to fix it</a></footer>
        </section>
      )}

      {level.exposed > 0 && <ReachMatrix data={data} />}

      <div className="columns">
        <section>
          <h2>Worst findings</h2>
          <ol className="short-list">
            {open.slice(0, 6).map((f) => <li key={f.id}><a href={`#/findings/${f.id}`}><SeverityLabel level={f.risk.severity} score={f.risk.score} /><span>{f.title}</span></a></li>)}
          </ol>
          {open.length === 0 && <p className="muted">Nothing to report.</p>}
        </section>
        <section>
          <h2>Looks dangerous, but is not</h2>
          <ul className="short-list contained-list">
            {analysis.refutations.slice(0, 4).map((r) => <li key={r.id}><a href={`#/findings/contained/${r.id}`}><span>{r.claim}</span><small>{r.reason}</small></a></li>)}
          </ul>
          {analysis.refutations.length === 0 && <p className="muted">No other control had to step in.</p>}
        </section>
      </div>
    </>
  );
}

type Row = 'Outsiders' | 'People' | 'Workloads and roles';

/** Who can get to administrator access or sensitive data, by account. */
function ReachMatrix({ data: { analysis } }: { data: Loaded }) {
  const rows: Row[] = ['Outsiders', 'People', 'Workloads and roles'];
  const account = new Map(analysis.resources.map((r) => [r.arn, r.account]));
  const cells = new Map<string, { admin: Set<string>; data: Set<string> }>();
  const cell = (row: Row, id: string): { admin: Set<string>; data: Set<string> } => {
    const key = `${row} ${id}`;
    let c = cells.get(key);
    if (!c) cells.set(key, (c = { admin: new Set(), data: new Set() }));
    return c;
  };
  for (const f of analysis.findings) {
    if (!f.goal) continue;
    const accounts = f.goal.type === 'admin' ? [f.goal.account] : [...new Set(f.goal.resources.map((r) => account.get(r) ?? ''))];
    for (const e of f.entryPoints) {
      const kind = kindOf(e.id);
      const row: Row = kind === 'outsider' ? 'Outsiders' : kind === 'user' || e.name.endsWith('(SSO)') ? 'People' : 'Workloads and roles';
      for (const a of accounts) cell(row, a)[f.goal.type].add(e.id);
    }
  }
  const max = Math.max(1, ...[...cells.values()].map((c) => c.admin.size));
  const involved = analysis.accounts.filter((a) => rows.some((r) => cells.has(`${r} ${a.id}`)));
  const quiet = analysis.accounts.length - involved.length;
  return (
    <section>
      <h2>Who can reach what</h2>
      <p className="muted">How many can become administrator of an account, and how many more can read its sensitive data, starting from what they have today.</p>
      <div className="scroll-x">
        <table className="matrix">
          <thead><tr><th scope="col"><span className="sr-only">Starting point</span></th>{involved.map((a) => <th scope="col" key={a.id}>{a.name}{a.environment !== 'unknown' && <small>{a.environment}</small>}</th>)}</tr></thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row}>
                <th scope="row">{row}</th>
                {involved.map((a) => {
                  const c = cells.get(`${row} ${a.id}`);
                  const more = c ? [...c.data].filter((x) => !c.admin.has(x)).length : 0;
                  return (
                    <td key={a.id} style={{ '--heat': c ? c.admin.size / max : 0 } as React.CSSProperties} className={c?.admin.size ? 'hot' : ''}>
                      {c?.admin.size || more ? <><b>{c?.admin.size ? `${c.admin.size} admin` : '–'}</b>{more > 0 && <small>{more} {c?.admin.size ? 'more ' : ''}to data</small>}</> : <span className="muted" aria-label="none">–</span>}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {quiet > 0 && <p className="muted">{quiet === 1 ? 'One other account is' : `${quiet} other accounts are`} out of reach.</p>}
    </section>
  );
}
