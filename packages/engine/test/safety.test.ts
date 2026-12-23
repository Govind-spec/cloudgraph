import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { expandAction } from '../src/catalog/catalog.ts';
import { inspect, type Inspection } from '../src/findings/analyze.ts';
import { outsiders } from '../src/findings/outsiders.ts';
import { ingest } from '../src/model/ingest.ts';
import type { Environment, Usage } from '../src/model/types.ts';
import { AttackEngine } from '../src/attack/engine.ts';
import { Authorizer, baseState, type Query } from '../src/policy/authorizer.ts';
import { asArray, type PolicyDocument, type RawStatement } from '../src/policy/document.ts';
import { changesBetween, type Change } from '../src/remediation/changes.ts';
import { applyEdits, EXTERNAL_ID_PLACEHOLDER, type Edit } from '../src/remediation/edits.ts';
import { optionsFor, plan, type PlannedFix } from '../src/remediation/plan.ts';
import { brokenUses } from '../src/remediation/usage.ts';
import { generateOrganization } from '../src/simulate/generate.ts';
import { larkspurPay } from '../src/simulate/larkspur.ts';
import { SCENARIOS } from '../src/simulate/scenarios.ts';
import { A, allow, deny, doc, environment, managed, role, trust, user } from './helpers.ts';

const VENDOR = '777777777777';
const STRANGER = '888888888888';
const USED = '2026-05-30T00:00:00Z';
const root = (account: string): string => `arn:aws:iam::${account}:root`;
const assume = (AWS: string | string[], extra: Partial<RawStatement> = {}): RawStatement => ({ Effect: 'Allow', Action: 'sts:AssumeRole', Principal: { AWS }, ...extra });
const needsMfa: RawStatement = { Sid: 'NeedsMfa', Effect: 'Deny', Action: 'sts:AssumeRole', Principal: '*', Condition: { BoolIfExists: { 'aws:MultiFactorAuthPresent': 'false' } } };
const boss = { policy: doc(allow('*')) };
const used = (env: Environment, arn: string, usage: Partial<Usage>): Environment => {
  env.usage.set(arn, { actions: {}, resources: {}, uncertain: [], ...usage });
  return env;
};
const can = (env: Environment, arn: string, action: string, resource: string): boolean =>
  new Authorizer(env).decide({ subject: { type: 'principal', state: baseState(env.principals.get(arn)!) }, action, resource }).verdict !== 'deny';
const after = (env: Environment, fixes: readonly { edits: Edit[] }[]): Environment => applyEdits(env, fixes.flatMap((f) => f.edits));
const optionsOf = (start: Inspection, rule: string): PlannedFix[] => start.analysis.findings.filter((f) => f.rule === rule).flatMap((f) => optionsFor(start, f));
const commands = (list: readonly Change[]): string[] => list.flatMap((c) => c.commands);
const statementsOf = (d: PolicyDocument | undefined): RawStatement[] => asArray(d?.Statement);

// ------------------------------------------------------------------ nothing opens up

/** A fixed pseudo-random sample of requests: everybody, inside and outside, against what the policies talk about. */
function requests(env: Environment, count: number, seed = 1): ((e: Environment) => Query | null)[] {
  const documents = [
    ...[...env.principals.values()].flatMap((p) => [...p.inline.map((i) => i.document), ...(p.trust ? [p.trust.document] : [])]),
    ...[...env.groups.values()].flatMap((g) => g.inline.map((i) => i.document)),
    ...[...env.managedPolicies.values()].flatMap((m) => m.versions.map((v) => v.document)),
    ...[...env.resources.values()].flatMap((r) => (r.policy ? [r.policy.document] : [])),
  ];
  const actions = [...new Set(documents.flatMap((d) => asArray(d.Statement)).flatMap((s) => [...asArray(s.Action), ...asArray(s.NotAction)]).flatMap((a) => (/[*?]/.test(a) ? expandAction(a).filter((_, i) => i % 97 === 0).map((x) => x.id) : [a])))];
  const targets = [...env.principals.keys(), ...env.managedPolicies.keys(), ...[...env.resources.values()].flatMap((r) => [r.arn, `${r.arn}/object`])];
  const subjects = [...[...env.principals.keys()].map((arn) => ({ arn })), ...outsiders(env)];
  let state = seed;
  const pick = <T>(list: readonly T[]): T => {
    state = (Math.imul(state, 1103515245) + 12345) & 0x7fffffff;
    return list[Math.floor((state / 0x80000000) * list.length)] as T;
  };
  return Array.from({ length: count }, () => {
    const [who, action, target] = [pick(subjects), pick(actions), pick(targets)];
    // A role is assumed far more often in these samples than chance would have it.
    const query = env.principals.get(target)?.kind === 'role' && state % 2 ? { action: 'sts:AssumeRole', resource: target } : { action, resource: target };
    return (e) => {
      if ('type' in who) return { subject: who, ...query };
      const p = e.principals.get(who.arn);
      return p ? { subject: { type: 'principal', state: baseState(p) }, ...query } : null;
    };
  });
}

const RANK = { deny: 0, conditional: 1, allow: 2 };

/** Requests that a list of edits makes easier. */
function widened(env: Environment, edits: readonly Edit[], sample: ReturnType<typeof requests>): string[] {
  const next = applyEdits(env, edits);
  const [before, now] = [new Authorizer(env), new Authorizer(next)];
  return sample.flatMap((make) => {
    const [a, b] = [make(env), make(next)];
    if (!a || !b) return [];
    const [old, is] = [before.decide(a).verdict, now.decide(b).verdict];
    return RANK[is] > RANK[old] ? [`${JSON.stringify(a.subject).slice(0, 120)} ${a.action} ${a.resource}: ${old} → ${is}`] : [];
  });
}

/** Inputs for which an earlier version opened something. */
const AWKWARD: Record<string, () => Environment> = {
  'an unknown account next to a Deny': () => environment({ users: { bob: { policy: doc(allow('s3:ListAllMyBuckets')) } }, roles: { ops: { ...boss, trust: doc(assume([root(STRANGER), user('bob')]), needsMfa) } } }),
  'a policy that is attached here and a boundary there': () => environment({
    users: { boss, alice: { attached: ['P'] }, bob: { attached: ['full'], boundary: 'P' } },
    policies: { P: doc(allow('iam:CreateAccessKey', user('*'))), full: doc(allow('*')) }, intent: { authorizedAdmins: [user('boss')] },
  }),
  'a public secret with a Deny': () => environment({ resources: [{ arn: `arn:aws:secretsmanager:us-east-1:${A}:secret:db-AbCdEf`, policy: doc({ ...allow('secretsmanager:GetSecretValue'), Principal: '*' }, { ...deny('secretsmanager:DeleteSecret'), Principal: '*' }) }] }),
  'a public key': () => environment({ resources: [{ arn: `arn:aws:kms:us-east-1:${A}:key/abc`, policy: doc({ ...allow('kms:*'), Principal: '*' }) }] }),
  'a policy from before variables existed': () => used(environment({ users: { eve: { policy: { Version: '2008-10-17', Statement: [allow('s3:*', 'arn:aws:s3:::home-${aws:username}/*'), allow('iam:*')] } } } }), user('eve'), { actions: { 's3:GetObject': USED } }),
  'a wildcard with a Deny inside two groups': () => used(environment({
    users: { dev: { groups: ['g1', 'g2'] } }, groups: { g1: { policy: doc(allow('*'), deny('iam:*', '*', { Sid: 'NoIam' })) }, g2: { policy: doc(allow('ec2:*'), deny('ec2:RunInstances', '*', { Sid: 'NoIam' })) } },
  }), user('dev'), { actions: { 'ec2:DescribeInstances': USED }, uncertain: ['s3:*'] }),
};

describe('no proposed change ever opens anything', () => {
  const check = (env: Environment, count: number, options = true): void => {
    const start = inspect(env);
    const sample = requests(env, count);
    const { fixes } = plan(start);
    expect(widened(env, fixes.flatMap((f) => f.edits), sample)).toEqual([]);
    for (const f of options ? [...fixes, ...start.analysis.findings.flatMap((x) => optionsFor(start, x))] : fixes) expect(widened(env, f.edits, sample)).toEqual([]);
  };

  it('in the demo', () => check(ingest(larkspurPay()), 1500, false));
  it.each(SCENARIOS)('in $id', (s) => check(ingest(s.vulnerable), 1000));
  it.each([1, 2, 3])('in generated organization %i', (seed) => check(ingest(generateOrganization({ principals: 30, seed })), 1000));
  it.each(Object.entries(AWKWARD))('with %s', (_, make) => check(make(), 1500));

  it('for any edit of any policies', async () => {
    const action = fc.constantFrom('*', 'iam:*', 'iam:PassRole', 'iam:PassRole', 's3:*', 's3:GetObject', 's3:Get*', 'sts:AssumeRole');
    const resource = fc.constantFrom('*', '*', role('app'), role('*'), 'arn:aws:s3:::data/*');
    const some = <T>(x: fc.Arbitrary<T>): fc.Arbitrary<T[]> => fc.uniqueArray(x, { minLength: 1, maxLength: 2 });
    const condition = fc.constantFrom<Pick<RawStatement, 'Condition'>>({}, { Condition: { Bool: { 'aws:MultiFactorAuthPresent': 'true' } } }, { Condition: { StringEquals: { 'aws:PrincipalOrgID': 'o-1' } } });
    const identity: fc.Arbitrary<RawStatement> = fc.record({ Effect: fc.constantFrom('Allow' as const, 'Allow' as const, 'Deny' as const), a: some(action), r: some(resource), not: fc.nat(5), c: condition })
      .map(({ Effect, a, r, not, c }) => ({ Effect, ...(not === 1 ? { NotAction: a } : { Action: a }), ...(not === 2 ? { NotResource: r } : { Resource: r }), ...c }));
    const principal = fc.constantFrom<NonNullable<RawStatement['Principal']>>('*', { AWS: '*' }, { AWS: root(STRANGER) }, { AWS: [root(STRANGER), user('eve')] }, { AWS: root(A), Service: 'ec2.amazonaws.com' });
    const shared = (Action: string, Resource?: string): fc.Arbitrary<RawStatement> => fc.record({ Effect: fc.constantFrom('Allow' as const, 'Allow' as const, 'Deny' as const), Principal: principal, c: condition })
      .map(({ c, ...s }) => ({ ...s, Action, ...(Resource ? { Resource } : {}), ...c }));
    const docs = (s: fc.Arbitrary<RawStatement>): fc.Arbitrary<PolicyDocument> => fc.array(s, { minLength: 1, maxLength: 2 }).map((list) => doc(...list));
    const spec = fc.record({ own: docs(identity), P: docs(identity), trust: docs(shared('sts:AssumeRole')), bucket: docs(shared('s3:GetObject', 'arn:aws:s3:::data/*')), bounded: fc.boolean() });
    const edit = fc.constantFrom<Edit>(
      { op: 'restrict', policy: `${user('eve')}|inline`, action: 'iam:PassRole', resources: null, keep: null }, { op: 'restrict', policy: managed('P'), action: 's3:GetObject', resources: null, keep: ['s3:ListBucket', 'iam:*'] },
      { op: 'restrict', policy: managed('P'), action: 'iam:PassRole', resources: [role('app')], keep: null }, { op: 'right-size', principal: user('eve') }, { op: 'deny', policy: managed('P'), sid: 'Stop', actions: ['iam:PassRole'] },
      { op: 'untrust', policy: `${role('app')}|trust`, principals: [STRANGER] }, { op: 'untrust', policy: `${role('app')}|trust`, principals: ['*'] }, { op: 'untrust', policy: `${role('app')}|trust`, principals: [user('eve')] },
      { op: 'untrust', policy: 'arn:aws:s3:::data|policy', principals: ['*'] }, { op: 'block-public-access', resource: 'arn:aws:s3:::data' }, { op: 'require-external-id', role: role('app'), accounts: [STRANGER] },
    );
    // Few enough to try every combination. A sample misses the rare policies that an edit can open.
    const everyRequest = (env: Environment): ReturnType<typeof requests> => ['iam:PassRole', 'iam:DeleteUser', 's3:GetObject', 'sts:AssumeRole'].flatMap((name) => {
      const target = { 's3:GetObject': 'arn:aws:s3:::data/object', 'iam:DeleteUser': user('bob') }[name] ?? role('app');
      const ask = (subject: Query['subject']): Query => ({ subject, action: name, resource: target });
      return [
        ...[user('eve'), user('bob'), role('app')].map((arn) => (e: Environment): Query | null => { const p = e.principals.get(arn); return p ? ask({ type: 'principal', state: baseState(p) }) : null; }),
        ...outsiders(env).map((who) => () => ask(who)), () => ask({ type: 'external', accountId: STRANGER }),
      ];
    });
    await fc.assert(fc.property(spec, fc.array(edit, { minLength: 1, maxLength: 3 }), (s, edits) => {
      const env = environment({
        users: { eve: { policy: s.own, attached: ['P'] }, bob: { policy: doc(allow('*')), boundary: 'P' } }, policies: { P: s.P },
        roles: { app: { policy: doc(allow('s3:*')), trust: s.trust, ...(s.bounded ? { boundary: 'P' } : {}) } }, resources: [{ arn: 'arn:aws:s3:::data', policy: s.bucket }],
      });
      used(env, user('eve'), { actions: { 's3:GetObject': USED }, resources: { 's3:GetObject': ['arn:aws:s3:::data'] }, uncertain: ['iam:PassRole'] });
      expect(widened(env, edits, everyRequest(env))).toEqual([]);
    }), { numRuns: 2000 });
  });
});

// ------------------------------------------------------------------ trust and sharing

describe('letting an outsider go', () => {
  it('keeps every Deny, and everybody else who is trusted', () => {
    const env = AWKWARD['an unknown account next to a Deny']!();
    const [fix] = plan(inspect(env)).fixes;
    expect(fix?.title).toBe(`Stop ops from trusting ${STRANGER}`);
    expect(statementsOf(after(env, [fix!]).principals.get(role('ops'))?.trust?.document)).toEqual([assume(user('bob')), needsMfa]);
  });

  it('covers every way in which the account is named', () => {
    const env = environment({ users: { bob: {} }, roles: { ops: { ...boss, trust: doc(assume([root(STRANGER), `arn:aws:iam::${STRANGER}:role/ci`, user('bob')]), assume(STRANGER)) } } });
    expect(statementsOf(after(env, plan(inspect(env)).fixes).principals.get(role('ops'))?.trust?.document)).toEqual([assume(user('bob'))]);
  });

  it('says so when it means deleting the role', () => {
    const env = environment({ roles: { ops: { ...boss, trust: doc(assume(root(STRANGER))) } } });
    const [option] = optionsOf(inspect(env), 'EXP-02');
    expect(option?.title).toBe(`Delete ops, which nobody but ${STRANGER} may assume`);
    expect(option?.changes.map((c) => c.title)).toEqual(['Delete role ops']);
    expect(after(env, [option!]).principals.has(role('ops'))).toBe(false);
  });

  it('is not automatic when the role is in use and would be gone', () => {
    const env = used(environment({ roles: { ops: { ...boss, trust: doc(assume(root(STRANGER))) } } }), role('ops'), { actions: { 's3:ListAllMyBuckets': USED } });
    expect(after(env, plan(inspect(env)).fixes).principals.has(role('ops'))).toBe(true);
  });

  it('leaves statements alone that ask for the organization', () => {
    const shared: RawStatement = { ...allow('s3:GetObject', 'arn:aws:s3:::assets/*'), Principal: '*', Condition: { StringEquals: { 'aws:PrincipalOrgID': 'o-1' } } };
    const env = environment({ resources: [{ arn: 'arn:aws:s3:::assets', policy: doc({ ...allow('s3:GetObject', 'arn:aws:s3:::assets/public/*'), Principal: '*' }, shared) }] });
    const next = after(env, [{ edits: [{ op: 'block-public-access', resource: 'arn:aws:s3:::assets' }] }]);
    expect(statementsOf(next.resources.get('arn:aws:s3:::assets')?.policy?.document)).toEqual([shared]);
  });

  it('does not propose to pin a subject when nobody is named', () => {
    const provider = `arn:aws:iam::${A}:oidc-provider/token.actions.githubusercontent.com`;
    const subject = (sub: string): PolicyDocument => trust({ Federated: provider }, { Action: 'sts:AssumeRoleWithWebIdentity', Condition: { StringLike: { 'token.actions.githubusercontent.com:sub': sub } } });
    const start = inspect(environment({ roles: { open: { trust: subject('repo:*') }, named: { trust: subject('repo:acme*') } } }));
    expect(optionsOf(start, 'EXP-03').map((o) => o.title)).toEqual(['Pin named to your own repositories']);
  });

  it('never leaves a key without a policy', () => {
    const start = inspect(AWKWARD['a public key']!());
    expect(start.analysis.findings.map((f) => f.rule)).toContain('EXP-01');
    expect(optionsOf(start, 'EXP-01')).toEqual([]);
  });
});

describe('asking a vendor for an external ID', () => {
  const secret = { Condition: { StringEquals: { 'sts:ExternalId': 'agreed-value' } } };
  const internal = assume(role('ci'));
  const env = environment({
    intent: { trustedAccounts: [VENDOR, '666666666666'] },
    roles: { ci: { policy: doc(allow('sts:AssumeRole', role('vendor'))) }, vendor: { policy: doc(allow('s3:*')), trust: doc(assume(root(VENDOR)), assume(root('666666666666'), secret), internal) } },
  });
  const [option] = optionsOf(inspect(env), 'EXP-02');

  it('changes only the statement that lets the vendor in without one', () => {
    expect(statementsOf(after(env, [option!]).principals.get(role('vendor'))?.trust?.document)).toEqual([
      assume(root(VENDOR), { Condition: { StringEquals: { 'sts:ExternalId': EXTERNAL_ID_PLACEHOLDER } } }), assume(root('666666666666'), secret), internal,
    ]);
  });

  it('gives commands that stop until the owner has set the value', () => {
    const [line] = commands(option!.changes).filter((c) => !c.startsWith('#'));
    expect(line).toMatch(/^: "\$\{EXTERNAL_ID:\?[^}]*\}" && aws iam update-assume-role-policy/);
    expect(line).not.toMatch(/file:\/\//); // the file still holds the placeholder
  });

  it('counts as breakage for a caller that has no such value', () => {
    used(env, role('ci'), { actions: { 'sts:AssumeRole': USED }, resources: { 'sts:AssumeRole': [role('vendor')] } });
    const next = applyEdits(env, [{ op: 'require-external-id', role: role('vendor'), accounts: [A] }]);
    expect(brokenUses(new AttackEngine(env), new AttackEngine(next))).toEqual([{ principal: role('ci'), action: 'sts:AssumeRole', resource: role('vendor'), lastUsed: USED, certain: true }]);
  });
});

// ------------------------------------------------------------------ what people need

describe('approved administrators', () => {
  it('keep their permissions, and the path to them is cut where it starts', () => {
    const env = environment({
      users: { dev: { policy: doc(allow(['sts:AssumeRole', 's3:ListAllMyBuckets'])) } },
      roles: { 'break-glass': { ...boss, trust: trust({ AWS: root(A) }) } }, intent: { authorizedAdmins: [role('break-glass')] },
    });
    used(env, role('break-glass'), { actions: { 'iam:ListUsers': USED } });
    used(env, user('dev'), { actions: { 's3:ListAllMyBuckets': USED } });
    const { fixes } = plan(inspect(env));
    expect(fixes.map((f) => f.title)).toEqual(['Remove sts:AssumeRole from inline (dev)']);
    expect(inspect(after(env, fixes)).traces).toEqual([]);
  });

  it('are protected from an identity that only their trust policy names', () => {
    const env = environment({
      users: { dev: { policy: doc(allow(['iam:PassRole', 'lambda:*'])) }, chief: {} },
      roles: { runner: { trust: trust({ Service: 'lambda.amazonaws.com' }) }, admin: { ...boss, trust: doc(assume([role('runner'), user('chief')])) } }, intent: { authorizedAdmins: [role('admin'), user('chief')] },
    });
    used(env, user('dev'), { actions: { 'iam:PassRole': USED, 'lambda:CreateFunction': USED, 'lambda:InvokeFunction': USED, 'lambda:UpdateFunctionCode': USED }, resources: { 'iam:PassRole': [role('runner')] } });
    const { fixes } = plan(inspect(env));
    expect(fixes[0]?.title).toBe('Stop admin from trusting runner');
    expect(inspect(after(env, fixes)).traces).toEqual([]);
    expect(statementsOf(after(env, fixes).principals.get(role('admin'))?.trust?.document)).toEqual([assume(user('chief'))]);
  });

  it('do not stand in the way when a policy shrinks that they do not depend on', () => {
    const shared = (chief: PolicyDocument): Environment => {
      const env = environment({ users: { dev: { groups: ['team'] }, chief: { groups: ['team'], policy: chief } }, groups: { team: { attached: ['T'] } }, policies: { T: doc(allow(['iam:PutUserPolicy', 's3:ListAllMyBuckets'])) }, intent: { authorizedAdmins: [user('chief')] } });
      for (const name of ['dev', 'chief']) used(env, user(name), { actions: { 's3:ListAllMyBuckets': USED } });
      return env;
    };
    expect(plan(inspect(shared(doc(allow('*'))))).fixes.map((f) => f.title)).toEqual(['Remove iam:PutUserPolicy from T']);
    const result = plan(inspect(shared(doc(allow('s3:ListAllMyBuckets')))));
    expect(result.fixes.flatMap((f) => f.edits).some((e) => 'policy' in e && e.policy === managed('T'))).toBe(false);
  });
});

describe('what may be in use', () => {
  const env = used(environment({
    users: { boss }, intent: { authorizedAdmins: [user('boss')] }, resources: [{ arn: 'arn:aws:s3:::data', policy: null }],
    roles: { app: { policy: doc(allow('iam:*', user('boss')), allow('*', ['arn:aws:s3:::data', 'arn:aws:s3:::data/*'])) } },
  }), role('app'), { actions: { 'iam:GetUser': USED }, uncertain: ['s3:*', 'iam:PassRole'] });

  it('stays when a wildcard is spelled out, in every statement of the policy', () => {
    const { fixes } = plan(inspect(env));
    expect(fixes.length).toBeGreaterThan(0);
    const next = after(env, fixes);
    expect(can(next, role('app'), 's3:GetObject', 'arn:aws:s3:::data/x')).toBe(true);
    expect(can(next, role('app'), 'iam:PassRole', user('boss'))).toBe(can(env, role('app'), 'iam:PassRole', user('boss')));
    expect(can(next, role('app'), 'iam:CreateAccessKey', user('boss'))).toBe(false);
  });

  it('is reported when it goes away, and not as certain', () => {
    const next = applyEdits(env, [{ op: 'set-document', policy: `${role('app')}|inline`, document: doc(allow(['iam:GetUser', 's3:ListBucket'])) }]);
    expect(brokenUses(new AttackEngine(env), new AttackEngine(next)).map((b) => [b.action, b.certain])).toEqual([['s3:*', false], ['iam:PassRole', false]]);
  });

  it('makes a change to a boundary one that needs confirmation', () => {
    const bounded = (uncertain: string[]): Environment => used(environment({ users: { dev: { policy: doc(allow(['iam:DeleteUserPermissionsBoundary', 's3:*'])), boundary: 'B' } }, policies: { B: doc(allow('*')) } }), user('dev'), { actions: { 's3:ListAllMyBuckets': USED }, uncertain });
    const protect = (e: Environment): boolean | undefined => optionsOf(inspect(e), 'GRD-01').find((o) => o.title.startsWith('Make B'))?.unverified;
    expect([protect(bounded([])), protect(bounded(['iam:*']))]).toEqual([false, true]);
  });
});

describe('what is in use', () => {
  it('is not lost to two changes that are each fine alone', () => {
    const env = used(environment({
      users: { b1: boss, b2: boss, alice: { attached: ['P1', 'P2'] } }, intent: { authorizedAdmins: [user('b1'), user('b2')] },
      policies: { P1: doc(allow('iam:CreateAccessKey', user('b1'))), P2: doc(allow('iam:CreateAccessKey', user('b2'))) },
    }), user('alice'), { actions: { 'iam:CreateAccessKey': USED } });
    const next = after(env, plan(inspect(env)).fixes);
    expect(['b1', 'b2'].some((b) => can(next, user('alice'), 'iam:CreateAccessKey', user(b)))).toBe(true);
  });

  it('includes access keys, which are not deleted while somebody works with them', () => {
    const env = environment({ users: { bot: {} } });
    const bot = env.principals.get(user('bot'))!;
    const keyed = (lastUsedAt: string): Environment => applyEdits(env, []) && { ...env, principals: new Map([[bot.arn, { ...bot, credentials: { console: false, mfa: false, accessKeys: [{ active: true, lastUsedAt }] } }]]) };
    const lost = (e: Environment): string[] => brokenUses(new AttackEngine(e), new AttackEngine(applyEdits(e, [{ op: 'delete-access-keys', user: bot.arn }]))).map((b) => b.action);
    expect(lost(keyed(USED))).toEqual(['access key']);
    expect(lost(keyed('2025-01-01T00:00:00Z'))).toEqual([]);
  });

  it('is recognized by the ARN of an object, when only the policy of the bucket changes', () => {
    const env = used(environment({ roles: { app: {} }, resources: [{ arn: 'arn:aws:s3:::data', policy: doc({ ...allow('s3:GetObject', 'arn:aws:s3:::data/*'), Principal: { AWS: role('app') } }) }] }), role('app'), { actions: { 's3:GetObject': USED }, resources: { 's3:GetObject': ['arn:aws:s3:::data/reports/x.csv'] } });
    const next = applyEdits(env, [{ op: 'set-document', policy: 'arn:aws:s3:::data|policy', document: null }]);
    expect(brokenUses(new AttackEngine(env), new AttackEngine(next)).map((b) => b.resource)).toEqual(['arn:aws:s3:::data/reports/x.csv']);
  });

  it('includes actions that the catalog does not know, and permissions that shrink to fewer resources', () => {
    const lost = (before: RawStatement, now: RawStatement, action: string): boolean[] => {
      const env = used(environment({ roles: { app: { policy: doc(before) } } }), role('app'), { actions: { [action]: USED } });
      const next = applyEdits(env, [{ op: 'set-document', policy: `${role('app')}|inline`, document: doc(now) }]);
      return brokenUses(new AttackEngine(env), new AttackEngine(next)).map((b) => b.certain);
    };
    expect(lost(allow('newservice:*'), allow('s3:*'), 'newservice:DoThing')).toEqual([true]);
    expect(lost(allow('s3:PutBucketTagging'), allow('s3:PutBucketTagging', 'arn:aws:s3:::other'), 's3:PutBucketTagging')).toEqual([false]);
    expect(lost(allow('s3:PutBucketTagging'), allow('s3:*'), 's3:PutBucketTagging')).toEqual([]);
  });
});

// ------------------------------------------------------------------ what AWS accepts

describe('commands that work', () => {
  const change = (env: Environment, ...edits: Edit[]): Change[] => changesBetween(env, applyEdits(env, edits));

  it('leave no old version behind, and never need a sixth one', () => {
    const old = doc(allow('iam:CreateAccessKey', user('*')));
    const env = environment({ users: { carol: { attached: ['dev'] } }, policies: { dev: { versions: { v1: old, v2: old, v3: doc(allow('iam:*'), allow('s3:*')), v4: old, v5: old }, default: 'v3' } } });
    const next = applyEdits(env, [{ op: 'restrict', policy: managed('dev'), action: 'iam:CreateAccessKey', resources: null, keep: [] }]);
    expect(next.managedPolicies.get(managed('dev'))).toMatchObject({ defaultVersionId: 'v6', versions: [{ id: 'v6' }] });
    const steps = commands(changesBetween(env, next)).map((c) => c.replace(/^aws iam (\S+) .*?(?:--version-id (v\d))?$/, '$1 $2').trim());
    expect(steps).toEqual(['delete-policy-version v1', 'delete-policy-version v2', 'delete-policy-version v4', 'delete-policy-version v5', 'create-policy-version', 'delete-policy-version v3']);
  });

  it('do not touch a boundary to empty a policy', () => {
    const env = AWKWARD['a policy that is attached here and a boundary there']!();
    const next = applyEdits(env, [{ op: 'restrict', policy: managed('P'), action: 'iam:CreateAccessKey', resources: null, keep: null }]);
    expect(next.principals.get(user('alice'))?.attached).toEqual([]);
    expect(next.principals.get(user('bob'))?.boundary).toBe(managed('P'));
    expect(next.managedPolicies.get(managed('P'))).toBe(env.managedPolicies.get(managed('P')));
  });

  it('stay within the size limits of IAM, with broader actions where needed', () => {
    const many = expandAction('ec2:Describe*').map((a) => a.id);
    const right = (statement: RawStatement): PolicyDocument | undefined => {
      const env = used(environment({ users: { eve: { policy: doc(statement) } } }), user('eve'), { actions: Object.fromEntries(many.map((a) => [a, USED])) });
      return applyEdits(env, [{ op: 'right-size', principal: user('eve') }]).principals.get(user('eve'))?.inline[0]?.document;
    };
    expect(many.length).toBeGreaterThan(100);
    expect(statementsOf(right(allow('ec2:*')))).toMatchObject([{ Action: 'ec2:Describe*' }]);
    expect(right(allow(many))).toEqual(doc(allow(many))); // it cannot be said shorter without allowing more, so nothing changes
  });

  it('remove old inline policies first when IAM would not take both', () => {
    const env = used(environment({ users: { eve: { policy: doc(allow('s3:*'), deny('ec2:*', '*', { Sid: 'x'.repeat(1300) })) } } }), user('eve'), { actions: { 's3:ListAllMyBuckets': USED } });
    const verbs = (e: Environment): string[] => commands(change(e, { op: 'right-size', principal: user('eve') })).map((c) => c.split(' ')[2] ?? '');
    expect(verbs(env)).toEqual(['delete-user-policy', 'put-user-policy']);
    expect(verbs(used(environment({ users: { eve: { policy: doc(allow('s3:*')) } } }), user('eve'), { actions: { 's3:ListAllMyBuckets': USED } }))).toEqual(['put-user-policy', 'delete-user-policy']);
  });

  it('give every statement a Sid of its own', () => {
    const guard = (Action: string): RawStatement => deny(Action, '*', { Sid: 'Guard' });
    const env = used(environment({ users: { dev: { groups: ['g1', 'g2'] } }, groups: { g1: { policy: doc(allow('ec2:*'), guard('iam:*')) }, g2: { policy: doc(guard('s3:*'), guard('iam:*')) } } }), user('dev'), { actions: { 'ec2:DescribeInstances': USED } });
    const document = applyEdits(env, [{ op: 'right-size', principal: user('dev') }]).principals.get(user('dev'))?.inline[0]?.document;
    expect(statementsOf(document).map((s) => s.Sid)).toEqual(['Ec2', 'Guard', 'Guard2']);
    const twice = applyEdits(environment({ users: { eve: { policy: doc(allow(['iam:PassRole', 'sts:AssumeRole'], '*', { Sid: 'Dev' })) } } }), ['iam:PassRole', 'sts:AssumeRole'].map((action): Edit => ({ op: 'restrict', policy: `${user('eve')}|inline`, action, resources: [role('app')], keep: null })));
    const sids = statementsOf(twice.principals.get(user('eve'))?.inline[0]?.document).map((s) => s.Sid);
    expect(new Set(sids).size).toBe(sids.length);
  });

  it('take a role out of its instance profiles, and clear a user, before they delete them', () => {
    const env = environment({ users: { eve: { groups: ['team'] } }, groups: { team: {} }, roles: { old: { policy: doc(allow('s3:*')) } } });
    env.principals.set(role('old'), { ...env.principals.get(role('old'))!, instanceProfiles: ['old-profile'] });
    expect(commands(change(env, { op: 'delete-principal', principal: role('old') })).map((c) => c.split(' ')[2])).toEqual(['remove-role-from-instance-profile', 'delete-role-policy', 'delete-role']);
    const forUser = commands(change(env, { op: 'delete-principal', principal: user('eve') })).join('\n');
    for (const step of ['remove-user-from-group', 'delete-login-profile', 'delete-access-key', 'deactivate-mfa-device']) expect(forUser).toContain(step);
    expect(forUser).toMatch(/delete-user --user-name eve$/);
  });

  it('point to IAM Identity Center for the roles it manages', () => {
    const arn = `arn:aws:iam::${A}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Support_4444c1d2e3f4a5b6`;
    const env = environment({ roles: { r: { policy: doc(allow(['iam:PassRole', 's3:GetObject'])) } } });
    const { inline, ...rest } = env.principals.get(role('r'))!;
    env.principals.set(arn, { ...rest, arn, name: 'AWSReservedSSO_Support_4444c1d2e3f4a5b6', inline: inline.map((p) => ({ ...p, ref: { ...p.ref, id: `${arn}|inline`, owner: arn } })) });
    const [only] = change(env, { op: 'restrict', policy: `${arn}|inline`, action: 'iam:PassRole', resources: null, keep: null });
    expect(only?.title).toMatch(/^Change the permission set Support in IAM Identity Center: update inline policy/);
    expect(only?.commands.every((c) => c.startsWith('#'))).toBe(true);
    expect(only?.after).toEqual(doc(allow('s3:GetObject')));
  });

  it('never change a policy that AWS maintains, in any partition', () => {
    const arn = 'arn:aws-us-gov:iam::aws:policy/PowerUserAccess';
    const d = { UserDetailList: [{ UserName: 'dev', Arn: user('dev'), AttachedManagedPolicies: [{ PolicyName: 'PowerUserAccess', PolicyArn: arn }], PermissionsBoundary: { PermissionsBoundaryArn: arn } }],
      Policies: [{ PolicyName: 'PowerUserAccess', Arn: arn, DefaultVersionId: 'v1', PolicyVersionList: [{ VersionId: 'v1', IsDefaultVersion: true, Document: doc(allow('*')) }] }] };
    const env = ingest({ format: 'cloudgraph/v1', name: 't', asOf: '2026-06-01T00:00:00Z', accounts: [{ id: A, name: 'a', authorizationDetails: d }] });
    const start = inspect(env);
    expect(applyEdits(env, [{ op: 'restrict', policy: arn, action: 'iam:PassRole', resources: null, keep: null }]).managedPolicies.get(arn)).toBe(env.managedPolicies.get(arn));
    for (const f of start.analysis.findings) for (const o of optionsFor(start, f)) expect(o.changes.map((c) => c.target)).not.toContain(arn);
  });

  it('call a bucket by its real name, and put the policy of a queue into its attribute', () => {
    const open = (service: string): PolicyDocument => doc({ ...allow(`${service}:*`), Principal: '*' }, { ...allow(`${service}:*`), Principal: { AWS: root(A) } });
    const queue = `arn:aws:sqs:us-east-1:${A}:jobs`;
    const env = environment({ resources: [{ arn: 'arn:aws:s3:::acme-exports', name: 'Customer exports', policy: open('s3') }, { arn: queue, policy: open('sqs') }] });
    const [first, second] = change(env, { op: 'block-public-access', resource: 'arn:aws:s3:::acme-exports' });
    for (const c of commands([first!, second!])) expect(c).toMatch(/--bucket acme-exports /);
    expect(second?.commands[0]).toContain(`file://${second?.file?.name}`);
    const [attribute] = change(env, { op: 'untrust', policy: `${queue}|policy`, principals: ['*'] });
    expect(JSON.parse((attribute?.file?.content as { Policy: string }).Policy)).toEqual(attribute?.after);
  });
});
