import { useEffect, useMemo, useState } from 'react';
import { call } from '../api.ts';
import type { PageProps } from '../App.tsx';
import type { AccessQuery, Answer, AnswerPart, Loaded } from '../protocol.ts';
import { Combobox, Problem, RequirementText, StatementBlock, useAsync, type Option } from '../ui.tsx';

export const identityOptions = ({ analysis }: Loaded): Option[] => {
  const accounts = new Map(analysis.accounts.map((a) => [a.id, a.name]));
  return [
    ...analysis.principals.map((p) => ({ value: p.arn, label: p.name, hint: `${p.kind} in ${accounts.get(p.account) ?? p.account}` })),
    { value: 'external:anonymous', label: 'Anyone on the internet', hint: 'no credentials' },
    { value: 'external:account:999999999999', label: 'Any AWS account', hint: 'outside the organization' },
  ];
};

const COMMON = ['s3:GetObject', 's3:PutBucketPolicy', 'iam:PassRole', 'iam:CreatePolicyVersion', 'iam:AttachRolePolicy', 'iam:DeleteUserPermissionsBoundary', 'sts:AssumeRole', 'kms:Decrypt', 'dynamodb:Scan', 'secretsmanager:GetSecretValue', 'lambda:UpdateFunctionCode', 'cloudtrail:StopLogging'];

export function Access({ data }: PageProps) {
  const identities = useMemo(() => identityOptions(data), [data]);
  const resources = useMemo<Option[]>(() => [
    ...data.analysis.resources.map((r) => ({ value: r.type === 's3:bucket' ? `${r.arn}/*` : r.arn, label: r.type === 's3:bucket' ? `${r.name}/*` : r.name, hint: r.type })),
    ...data.analysis.principals.map((p) => ({ value: p.arn, label: p.name, hint: p.kind })),
    { value: '*', label: '*', hint: 'any resource' },
  ], [data]);
  const examples = useMemo(() => examplesFor(data), [data]);
  const [query, setQuery] = useState<AccessQuery>(() => examples[0]?.query ?? { who: identities[0]?.value ?? '', action: 's3:GetObject', resource: '*', context: {} });
  const [extra, setExtra] = useState({ key: '', value: '' });
  const [actions, setActions] = useState<Option[]>(() => COMMON.map((a) => ({ value: a, label: a })));
  const complete = query.who && query.action.includes(':') && query.resource;
  const { value, error } = useAsync(complete ? () => call('query', [query]) : null, [query]);

  useEffect(() => {
    const service = query.action.split(':')[0];
    if (!service) return;
    let live = true;
    void call('suggestActions', [`${service}:`]).then((found) => {
      if (live) setActions([...found.map((a) => ({ value: a.id, label: a.id, hint: a.level.toLowerCase() })), ...COMMON.filter((c) => !found.some((f) => f.id === c)).map((a) => ({ value: a, label: a }))]);
    });
    return () => { live = false; };
  }, [query.action]);

  return (
    <div className="ask">
      <h1>Can they do this?</h1>
      <p className="muted">Decides one request the way AWS would, with every policy type that takes part, and shows the reasoning.</p>
      <form onSubmit={(e) => e.preventDefault()}>
        <Combobox label="Who" options={identities} value={query.who} onChange={(who) => setQuery({ ...query, who })} />
        <Combobox label="Action" mono options={actions} value={query.action} onChange={(action) => setQuery({ ...query, action })} />
        <Combobox label="Resource" mono options={resources} value={query.resource} onChange={(resource) => setQuery({ ...query, resource })} />
      </form>
      <details className="context" open={Object.keys(query.context).length > 0 || undefined}>
        <summary>Request context{Object.keys(query.context).length > 0 && ` (${Object.keys(query.context).length})`}</summary>
        <p className="muted">Fix the value of a condition key, for example <code>aws:MultiFactorAuthPresent</code>. For keys you leave out, CloudGraph works out which value would be needed.</p>
        {Object.entries(query.context).map(([key, v]) => <p key={key} className="context-entry"><code>{key}</code> = <code>{v}</code> <button type="button" className="quiet" onClick={() => setQuery({ ...query, context: Object.fromEntries(Object.entries(query.context).filter(([k]) => k !== key)) })}>Remove</button></p>)}
        <form className="context-add" onSubmit={(e) => { e.preventDefault(); if (extra.key.trim()) { setQuery({ ...query, context: { ...query.context, [extra.key.trim()]: extra.value } }); setExtra({ key: '', value: '' }); } }}>
          <div className="field"><label htmlFor="ctx-key">Key</label><input id="ctx-key" className="mono" value={extra.key} onChange={(e) => setExtra({ ...extra, key: e.target.value })} placeholder="aws:SourceIp" /></div>
          <div className="field"><label htmlFor="ctx-value">Value</label><input id="ctx-value" className="mono" value={extra.value} onChange={(e) => setExtra({ ...extra, value: e.target.value })} placeholder="203.0.113.7" /></div>
          <button type="submit">Add</button>
        </form>
      </details>
      {error && <Problem>{error}</Problem>}
      {value && <Verdict answer={value} />}
      <section className="examples"><h2>Questions worth asking</h2><ul>{examples.map((x) => <li key={x.label}><button type="button" className="link" onClick={() => { setQuery(x.query); window.scrollTo({ top: 0 }); }}>{x.label}</button></li>)}</ul></section>
    </div>
  );
}

const MARK = { pass: 'Passes', fail: 'Stops it', conditional: 'Depends', 'not-applicable': 'Not involved' } as const;

function Verdict({ answer: { verdict, requirements, known, decrypt, ...request } }: { answer: Answer }) {
  return (
    <section className="verdict" aria-live="polite">
      <h2 className={`verdict-${verdict}`}>{{ allow: 'Yes', conditional: 'Yes, if conditions are met', deny: 'No' }[verdict]}</h2>
      {!known && <p className="note">This action is not in the AWS catalog. Check the spelling.</p>}
      {verdict === 'deny' && request.check.verdict !== 'deny' && <p>The call itself is allowed, but the data is encrypted and the key cannot be used.</p>}
      {verdict !== 'deny' && requirements.length > 0 && <ul className="requirements">{requirements.map((r) => <li key={`${r.key} ${r.value}`}><RequirementText requirement={r} /></li>)}</ul>}
      <Layers part={request} />
      {decrypt && <><h3 className="also">The data is encrypted, so AWS also checks <code>kms:Decrypt</code></h3><Layers part={decrypt} /></>}
    </section>
  );
}

function Layers({ part: { check, layers, conflict } }: { part: AnswerPart }) {
  return (
    <>
      {conflict && <p className="note">Conditions along the way contradict each other, so no request can satisfy all of them.</p>}
      <ol className="layers">
        {layers.map((l) => (
          <li key={l.title} className={`layer layer-${l.outcome}`}>
            <span className="layer-mark" aria-hidden="true"><svg viewBox="0 0 14 14" width="12" height="12">{l.outcome === 'pass' ? <path d="M2 7.5 5.5 11 12 3.5" /> : l.outcome === 'fail' ? <path d="M3 3l8 8M11 3l-8 8" /> : l.outcome === 'conditional' ? <path d="M4.5 5a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .7-1 1.5M7 11.2v.3" /> : <path d="M3 7h8" />}</svg></span>
            <div>
              <h3>{l.title} <small>{MARK[l.outcome]}</small></h3>
              <p>{l.detail}</p>
              {l.statements.length > 0 && <details><summary>{l.statements.length === 1 ? 'Show the statement' : `Show ${l.statements.length} statements`}</summary>{l.statements.map((s, i) => <StatementBlock key={i} view={s} />)}</details>}
            </div>
          </li>
        ))}
      </ol>
      <p className="muted">Evaluated on <code className="arn">{check.resource}</code></p>
    </>
  );
}

/** Built from the results, so they make sense for any environment. */
function examplesFor({ analysis }: Loaded): { label: string; query: AccessQuery }[] {
  const names = new Map([...analysis.principals, ...analysis.resources].map((x) => [x.arn, x.name]));
  const out: { label: string; query: AccessQuery }[] = [];
  const boundary = analysis.principals.find((p) => p.kind === 'user' && p.boundary);
  if (boundary) out.push({ label: `Can ${boundary.name} remove their own permissions boundary?`, query: { who: boundary.arn, action: 'iam:DeleteUserPermissionsBoundary', resource: boundary.arn, context: {} } });
  for (const r of analysis.refutations) {
    const target = r.targets[0];
    if (r.kind === 'data' && target && names.has(r.principal)) { out.push({ label: `Can ${names.get(r.principal)} read ${names.get(target) ?? target}?`, query: { who: r.principal, action: target.startsWith('arn:aws:s3') ? 's3:GetObject' : 'secretsmanager:GetSecretValue', resource: target.startsWith('arn:aws:s3') ? `${target}/*` : target, context: {} } }); break; }
  }
  for (const f of analysis.findings) {
    const check = f.steps.flatMap((s) => s.checks.map((c) => ({ ...c, actor: s.actor, actorName: s.actorName }))).find((c) => c.requirements.length > 0 && names.has(c.actor));
    if (check) { out.push({ label: `Under which conditions can ${check.actorName} use ${check.action}?`, query: { who: check.actor, action: check.action, resource: check.resource, context: {} } }); break; }
  }
  const path = analysis.findings.find((f) => f.rule === 'ESC-01');
  const first = path?.steps[0]?.checks[0];
  if (path?.steps[0] && first && names.has(path.steps[0].actor)) out.push({ label: `Can ${path.steps[0].actorName} use ${first.action}?`, query: { who: path.steps[0].actor, action: first.action, resource: first.resource, context: {} } });
  const bucket = analysis.resources.find((r) => r.type === 's3:bucket');
  if (bucket) out.push({ label: `Can anyone on the internet read ${bucket.name}?`, query: { who: 'external:anonymous', action: 's3:GetObject', resource: `${bucket.arn}/*`, context: {} } });
  return out;
}
