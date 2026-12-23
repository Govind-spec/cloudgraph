import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { inspect } from '../src/findings/analyze.ts';
import { compare } from '../src/diff/compare.ts';
import { ingest } from '../src/model/ingest.ts';
import type { Environment } from '../src/model/types.ts';
import { Authorizer, baseState } from '../src/policy/authorizer.ts';
import { asArray, type PolicyDocument, type RawStatement } from '../src/policy/document.ts';
import { applyEdits, type Edit } from '../src/remediation/edits.ts';
import { changesBetween } from '../src/remediation/changes.ts';
import { hittingSet } from '../src/remediation/plan.ts';
import { generateOrganization } from '../src/simulate/generate.ts';
import { AccountBuilder, policy, service } from '../src/simulate/builder.ts';
import { A, allow, deny, doc, environment, managed, role, trust, user } from './helpers.ts';

const documentOf = (env: Environment, arn: string): PolicyDocument | undefined => env.principals.get(arn)?.inline[0]?.document;
const can = (env: Environment, arn: string, action: string, resource: string): boolean =>
  new Authorizer(env).decide({ subject: { type: 'principal', state: baseState(env.principals.get(arn)!) }, action, resource }).verdict !== 'deny';

describe('edits', () => {
  const restrict = (statement: RawStatement, edit: Partial<Extract<Edit, { op: 'restrict' }>>): Environment =>
    applyEdits(environment({ users: { eve: { policy: doc(statement) } } }), [{ op: 'restrict', policy: `${user('eve')}|inline`, action: 'iam:PassRole', resources: null, keep: null, ...edit }]);

  it('drops an action and keeps its neighbors', () => {
    const env = restrict(allow(['iam:PassRole', 's3:GetObject']), {});
    expect(documentOf(env, user('eve'))?.Statement).toEqual([allow('s3:GetObject')]);
  });

  it('removes a policy that has no statements left', () => {
    expect(restrict(allow('iam:PassRole'), {}).principals.get(user('eve'))?.inline).toEqual([]);
  });

  it('limits an action to resources, and never to ones that were not allowed', () => {
    const env = restrict(allow('iam:PassRole', role('app-*')), { resources: [role('app-1'), role('other')] });
    expect(can(env, user('eve'), 'iam:PassRole', role('app-1'))).toBe(true);
    expect(can(env, user('eve'), 'iam:PassRole', role('app-2'))).toBe(false);
    expect(can(env, user('eve'), 'iam:PassRole', role('other'))).toBe(false);
  });

  it('carves an action out of a wildcard with a Deny, or replaces the wildcard when usage is known', () => {
    const denied = restrict(allow('iam:*'), {});
    expect(can(denied, user('eve'), 'iam:PassRole', role('x'))).toBe(false);
    expect(can(denied, user('eve'), 'iam:GetRole', role('x'))).toBe(true);
    const spelled = restrict(allow('iam:*'), { keep: ['iam:getrole'] });
    expect(asArray(documentOf(spelled, user('eve'))?.Statement)).toEqual([allow('iam:GetRole')]);
  });

  it('carves an action out of Allow with NotAction', () => {
    const env = restrict({ Effect: 'Allow', NotAction: 's3:*', Resource: '*' }, {});
    expect(can(env, user('eve'), 'iam:PassRole', role('x'))).toBe(false);
    expect(can(env, user('eve'), 'ec2:RunInstances', '*')).toBe(true);
  });

  it('applies several edits to the same policy one after the other', () => {
    const env = applyEdits(environment({ users: { eve: { policy: doc(allow(['iam:PassRole', 'lambda:CreateFunction', 's3:GetObject'])) } } }), [
      { op: 'restrict', policy: `${user('eve')}|inline`, action: 'iam:PassRole', resources: null, keep: null },
      { op: 'restrict', policy: `${user('eve')}|inline`, action: 'lambda:CreateFunction', resources: null, keep: null },
    ]);
    expect(documentOf(env, user('eve'))?.Statement).toEqual([allow('s3:GetObject')]);
  });

  it('pins a federated subject at the organization name', () => {
    const condition = (sub: string): RawStatement['Condition'] => ({ StringLike: { 'token.actions.githubusercontent.com:sub': sub } });
    const env = environment({ roles: { ci: { trust: trust({ Federated: 'arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com' }, { Condition: condition('repo:acme*') }) } } });
    const next = applyEdits(env, [{ op: 'pin-federated-subject', role: role('ci') }]);
    expect(asArray(next.principals.get(role('ci'))?.trust?.document.Statement)[0]?.Condition).toEqual(condition('repo:acme/*'));
  });
});

describe('commands', () => {
  it('quotes names that would mean something to a shell', () => {
    const env = environment({ resources: [{ arn: 'arn:aws:s3:::x$(touch pwned)', name: 'x$(touch pwned)', policy: doc({ ...allow('s3:GetObject'), Principal: '*' }) }] });
    const [first] = changesBetween(env, applyEdits(env, [{ op: 'block-public-access', resource: 'arn:aws:s3:::x$(touch pwned)' }]));
    expect(first?.commands[0]).toContain(`--bucket 'x$(touch pwned)' `);
  });
});

describe('least-privilege synthesis', () => {
  const build = (used: Record<string, { on?: string[] }>, ...statements: RawStatement[]): Environment => {
    const a = new AccountBuilder(A, 'alpha', 'production', '2026-06-01T00:00:00Z');
    a.bucket('photos');
    a.role('app', { trust: service('lambda'), inline: { access: policy(...statements) }, used });
    return ingest({ format: 'cloudgraph/v1', name: 't', asOf: '2026-06-01T00:00:00Z', accounts: [a.build()] });
  };
  const tight = (env: Environment): Environment => applyEdits(env, [{ op: 'right-size', principal: role('app') }]);

  it('uses observed resources, and object ARNs for object actions', () => {
    const env = tight(build({ 's3:GetObject': { on: ['arn:aws:s3:::photos'] } }, allow('s3:*')));
    expect(can(env, role('app'), 's3:GetObject', 'arn:aws:s3:::photos/a.png')).toBe(true);
    expect(can(env, role('app'), 's3:GetObject', 'arn:aws:s3:::other/a.png')).toBe(false);
    expect(can(env, role('app'), 's3:PutObject', 'arn:aws:s3:::photos/a.png')).toBe(false);
  });

  it('keeps conditions together with the statement they belong to', () => {
    const office = { IpAddress: { 'aws:SourceIp': '203.0.113.0/24' } };
    const env = tight(build({ 's3:GetObject': { on: ['arn:aws:s3:::photos'] } }, allow('s3:GetObject', 'arn:aws:s3:::photos/*', { Condition: office }), allow('s3:GetObject', 'arn:aws:s3:::other/*')));
    const decision = new Authorizer(env).decide({ subject: { type: 'principal', state: baseState(env.principals.get(role('app'))!) }, action: 's3:GetObject', resource: 'arn:aws:s3:::photos/a' });
    expect(decision.verdict).toBe('conditional');
  });

  it('never drops a permission whose use AWS does not record', () => {
    const env = build({ 's3:ListBucket': {} }, allow('s3:*'), allow(['sqs:SendMessage', 'iam:Pass*']), { Effect: 'Allow', NotAction: ['iam:*', 's3:*', 'dynamodb:Delete*'], Resource: '*' });
    env.usage.set(role('app'), { ...env.usage.get(role('app'))!, uncertain: ['iam:PassRole', 's3:*', 'dynamodb:*'] });
    const next = tight(env);
    for (const action of ['s3:GetObject', 's3:ListBucket', 'iam:PassRole', 'dynamodb:Query']) expect([action, can(next, role('app'), action, '*')]).toEqual([action, true]);
    for (const action of ['sqs:SendMessage', 'dynamodb:DeleteTable', 'ec2:RunInstances']) expect([action, can(next, role('app'), action, '*')]).toEqual([action, false]);
  });

  it('keeps explicit denies', () => {
    const env = tight(build({ 's3:GetObject': {} }, allow('s3:*'), deny('s3:GetObject', 'arn:aws:s3:::photos/secret/*')));
    expect(can(env, role('app'), 's3:GetObject', 'arn:aws:s3:::photos/secret/x')).toBe(false);
  });

  it('never allows more than before, for random policies and usage', async () => {
    const actions = ['s3:GetObject', 's3:PutObject', 's3:ListBucket', 'iam:PassRole', 'dynamodb:Query'];
    const resources = ['*', 'arn:aws:s3:::photos/*', 'arn:aws:s3:::photos/a*', 'arn:aws:s3:::*', role('*'), role('x')];
    const targets = ['arn:aws:s3:::photos/a1', 'arn:aws:s3:::photos/b', 'arn:aws:s3:::photos', 'arn:aws:s3:::zzz/a', role('x'), role('y')];
    const condition = fc.constantFrom<RawStatement['Condition']>(undefined, { Bool: { 'aws:MultiFactorAuthPresent': 'true' } }, { StringEquals: { 'aws:PrincipalTag/team': 'red' } });
    const statement = fc.record({
      Effect: fc.constantFrom('Allow' as const, 'Allow' as const, 'Deny' as const), not: fc.boolean(),
      Action: fc.oneof(fc.subarray(actions, { minLength: 1 }), fc.constantFrom('s3:*', '*', 's3:Get*')), Resource: fc.subarray(resources, { minLength: 1, maxLength: 2 }), Condition: condition,
    }).map(({ Effect, not, Action, Resource, Condition }): RawStatement => ({ Effect, Action, ...(not ? { NotResource: Resource } : { Resource }), ...(Condition ? { Condition } : {}) }));
    const uncertain = fc.subarray(['s3:*', 'iam:PassRole', '*', 'dynamodb:Q*']);
    const used = fc.dictionary(fc.constantFrom(...actions), fc.record({ on: fc.subarray(targets) }), { minKeys: 1, maxKeys: 4 });
    const rank = { deny: 0, conditional: 1, allow: 2 };
    let checked = 0;
    await fc.assert(fc.property(fc.array(statement, { minLength: 1, maxLength: 4 }), used, uncertain, (statements, usage, open) => {
      const env = build(usage, ...statements);
      env.usage.set(role('app'), { ...env.usage.get(role('app'))!, uncertain: open });
      const next = tight(env);
      const before = new Authorizer(env);
      const after = new Authorizer(next);
      for (const action of actions) for (const resource of targets) {
        const ask = (auth: Authorizer, e: Environment) => rank[auth.decide({ subject: { type: 'principal', state: baseState(e.principals.get(role('app'))!) }, action, resource }).verdict];
        expect(ask(after, next)).toBeLessThanOrEqual(ask(before, env));
        checked++;
      }
    }), { numRuns: 400 });
    expect(checked).toBeGreaterThan(10_000);
  });
});

describe('hitting set', () => {
  const exhaustive = (size: number, cuts: { cost: number; hits: Set<number> }[]): number => {
    let best = Infinity;
    for (let mask = 0; mask < 1 << cuts.length; mask++) {
      const chosen = cuts.filter((_, i) => mask & (1 << i));
      if (Array.from({ length: size }, (_, i) => i).every((i) => chosen.some((c) => c.hits.has(i)))) best = Math.min(best, chosen.reduce((n, c) => n + c.cost, 0));
    }
    return best;
  };

  it('matches exhaustive search', async () => {
    const cut = fc.record({ cost: fc.integer({ min: 1, max: 9 }), hits: fc.uniqueArray(fc.integer({ min: 0, max: 6 }), { minLength: 1, maxLength: 4 }) });
    await fc.assert(fc.property(fc.array(cut, { minLength: 1, maxLength: 9 }), (raw) => {
      const cuts = raw.map((c) => ({ cost: c.cost, hits: new Set(c.hits) }));
      const reachable = [...new Set(raw.flatMap((c) => c.hits))].sort();
      const relabeled = cuts.map((c) => ({ cost: c.cost, hits: new Set([...c.hits].map((h) => reachable.indexOf(h))) }));
      const cost = hittingSet(reachable.length, relabeled).reduce((n, c) => n + c.cost, 0);
      expect(cost).toBe(exhaustive(reachable.length, relabeled));
    }), { numRuns: 500 });
  });

  it('ignores elements that nothing can hit', () => {
    expect(hittingSet(2, [{ cost: 1, hits: new Set([0]) }])).toHaveLength(1);
  });
});

describe('comparison', () => {
  it('treats data that an administrator could already read as nothing new', () => {
    const spec = {
      roles: { app: { attached: ['boss'], trust: trust({ Service: 'lambda.amazonaws.com' }) } },
      policies: { boss: doc(allow('*')), reader: doc(allow('s3:GetObject')) },
      resources: [{ arn: 'arn:aws:s3:::vault', sensitivity: 'restricted' as const, policy: null }],
    };
    const before = inspect(environment(spec));
    const after = inspect(applyEdits(before.env, [{ op: 'detach', principal: role('app'), policy: managed('boss') }, { op: 'attach', principal: role('app'), policy: managed('reader') }]));
    const c = compare(before, after);
    expect(c.verdict).toBe('safer');
    expect(c.reach).toEqual([expect.objectContaining({ type: 'admin', change: 'lost' })]);
  });

  it('reports a new path as introduced', () => {
    const before = inspect(environment({ users: { eve: { policy: doc(allow('s3:GetObject')) } }, resources: [] }));
    const after = inspect(applyEdits(before.env, [{ op: 'set-document', policy: `${user('eve')}|extra`, document: doc(allow('iam:PutUserPolicy', user('eve'))) }]));
    const c = compare(before, after);
    expect(c.verdict).toBe('riskier');
    expect(c.findings.introduced.map((f) => f.rule)).toEqual(['ESC-01']);
    expect(compare(after, before).findings.fixed.map((f) => f.rule)).toEqual(['ESC-01']);
  });
});

describe('monotonicity', () => {
  /**
   * Taking an Allow statement away can never let anyone reach something new. The total score is not monotone, and should
   * not be: a path to data that an identity may read anyway is no finding, until the direct permission is gone.
   */
  it.each([1, 2, 3, 4, 5, 6])('removing permissions never extends what anyone can reach (seed %i)', (seed) => {
    const env = ingest(generateOrganization({ principals: 40, seed, accountSize: 20 }));
    const start = inspect(env);
    const inline = [...env.principals.values()].flatMap((p) => p.inline);
    for (let i = 0; i < inline.length; i += 3) {
      const target = inline[i]!;
      const kept = asArray(target.document.Statement).filter((s, j) => s.Effect === 'Deny' || j > 0);
      const after = inspect(applyEdits(env, [{ op: 'set-document', policy: target.ref.id, document: { ...target.document, Statement: kept } }]));
      const c = compare(start, after);
      expect(c.reach.filter((r) => r.change === 'gained')).toEqual([]);
      expect(c.findings.introduced.filter((f) => f.goal).map((f) => f.title)).toEqual([]);
    }
  });
});
