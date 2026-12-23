import { describe, expect, it } from 'vitest';
import { compare, type Comparison } from '../src/diff/compare.ts';
import { inspect } from '../src/findings/analyze.ts';
import type { Bundle } from '../src/model/bundle.ts';
import { ingest } from '../src/model/ingest.ts';
import { comparisonMarkdown } from '../src/report/markdown.ts';
import { larkspurPay } from '../src/simulate/larkspur.ts';
import { A, allow, B, deny, doc, environment, managed, role, trust, user, type Spec } from './helpers.ts';

const between = (before: Spec, after: Spec): Comparison => compare(inspect(environment(before)), inspect(environment(after)));
const boss = { policy: doc(allow('*')) };
const data = (sensitivity: 'internal' | 'confidential' | 'restricted', name = 'data'): NonNullable<Spec['resources']>[number] => ({ arn: `arn:aws:s3:::${name}`, sensitivity, policy: null });
const reader = (name = 'data'): NonNullable<Spec['users']> => ({ eve: { policy: doc(allow(['s3:GetObject', 's3:ListBucket'], [`arn:aws:s3:::${name}`, `arn:aws:s3:::${name}/*`])) } });

describe('the verdict', () => {
  const approved = { users: { boss }, intent: { authorizedAdmins: [user('boss'), role('admin')] } };
  const hard: Spec = { ...approved, users: { boss, dev: { policy: doc(allow('sts:AssumeRole')) } }, roles: { admin: { ...boss, trust: trust({ AWS: `arn:aws:iam::${A}:root` }, { Condition: { Bool: { 'aws:MultiFactorAuthPresent': 'true' } } }) } } };
  const easy: Spec = { ...hard, users: { boss, dev: { policy: doc(allow('iam:CreateAccessKey', user('boss'))) } } };

  it('is riskier when the same goal gets easier to reach by another route', () => {
    const worse = between(hard, easy);
    expect(worse.findings.introduced).toEqual([]);
    const [moved] = worse.findings.rerouted;
    expect(moved!.finding.risk.score).toBeGreaterThan(moved!.before);
    expect([worse.verdict, worse.worst]).toEqual(['riskier', moved!.finding.risk.severity]);
    expect(between(easy, hard)).toMatchObject({ verdict: 'safer', worst: null });
  });

  it('counts new access to sensitive data, without an attack', () => {
    const from = (sensitivity: 'internal' | 'confidential' | 'restricted'): Comparison => between({ users: { eve: {} }, resources: [data(sensitivity)] }, { users: reader(), resources: [data(sensitivity)] });
    expect(from('restricted')).toMatchObject({ verdict: 'riskier', worst: 'high', access: [{ before: 'none', after: 'read', severity: 'high' }] });
    expect(from('confidential')).toMatchObject({ verdict: 'riskier', worst: 'medium' });
    expect(from('internal')).toMatchObject({ verdict: 'neutral', worst: null });
  });

  it('sees who can read a data store that is new, except for approved administrators', () => {
    const c = between({ users: { boss, ...reader('new') }, intent: approved.intent }, { users: { boss, ...reader('new') }, intent: approved.intent, resources: [data('restricted', 'new')] });
    expect(c.access.map((a) => [a.principalName, a.severity]).sort()).toEqual([['boss', null], ['eve', 'high']]);
    expect(c.worst).toBe('high');
  });
});

describe('a second snapshot that is incomplete', () => {
  const larkspur = (change: (b: Bundle) => void): Comparison => {
    const after = structuredClone(larkspurPay());
    change(after);
    return compare(inspect(ingest(larkspurPay())), inspect(ingest(after)));
  };

  it.each<[string, (b: Bundle) => void, RegExp]>([
    ['an account', (b) => void b.accounts.pop(), /^Account \d+ \(.+\) is missing\.$/],
    ['a policy that is in use', (b) => b.accounts.forEach((a) => (a.authorizationDetails.Policies = [])), /its document was not collected/],
    ['the credential reports', (b) => b.accounts.forEach((a) => delete a.credentialReport), /has no credential report\.$/],
    ['last-accessed data', (b) => b.accounts.forEach((a) => delete a.lastAccessed), /has less last-accessed data\.$/],
    ['the resources of an account', (b) => b.accounts.forEach((a) => delete a.resources), /has no resources\.$/],
    ['whatever the collector could not read', (b) => void (b.warnings = ['Account 1: S3 buckets could not be read (AccessDenied).']), /could not be read/],
  ])('never looks safer without %s', (_, change, message) => {
    const c = larkspur(change);
    expect(c.incomplete.some((w) => message.test(w))).toBe(true);
    expect(['safer', 'neutral']).not.toContain(c.verdict);
    expect(comparisonMarkdown(c)).toContain('**Missing from the second snapshot**');
  });

  it('is not confused with one that has the same gaps as the first', () => {
    const start = inspect(ingest({ ...larkspurPay(), warnings: ['Account 1: no luck.'] }));
    const c = compare(start, inspect(ingest({ ...larkspurPay(), warnings: ['Account 1: no luck.'] })));
    expect(c).toMatchObject({ verdict: 'neutral', incomplete: [], warnings: { after: ['Account 1: no luck.'] } });
    expect(comparisonMarkdown(c)).toContain('Account 1: no luck.');
  });
});

describe('the list of changes', () => {
  it('is empty for two copies of the same snapshot', () => {
    expect(compare(inspect(ingest(larkspurPay())), inspect(ingest(structuredClone(larkspurPay())))).changes).toEqual([]);
  });

  it('includes what was added', () => {
    const before: Spec = { accounts: [A], users: { eve: {} }, groups: { team: {} }, policies: { P: doc(allow('s3:*')) }, resources: [data('internal')] };
    const after: Spec = { accounts: [A], users: { eve: { groups: ['team'], attached: ['P'], tags: { team: 'x' } }, zed: {} }, roles: { app: {} }, groups: { team: {}, more: {} }, policies: { P: doc(allow('s3:*')), Q: doc(allow('ec2:*')) }, resources: [data('internal'), data('internal', 'second')] };
    expect(between(before, after).changes.map((c) => c.title)).toEqual([
      'Attach P to eve', 'Add eve to group team', 'Change the tags of eve', 'Create user zed', 'Create role app', 'Create group more', 'Create managed policy Q', 'Add s3:bucket second',
    ]);
    expect(between(after, before).changes.map((c) => c.title)).toEqual(expect.arrayContaining(['Delete user zed', 'Delete role app', 'Delete group more', 'Delete managed policy Q', 'Remove s3:bucket second', 'Remove eve from group team']));
  });

  it('finds guardrails by their ID, not by their position', () => {
    const scp = (id: string, name: string, document: ReturnType<typeof doc>) => ({ id, name, type: 'SERVICE_CONTROL_POLICY' as const, document });
    const org = (policies: string[]): Spec => ({ users: { eve: { policy: doc(allow('iam:*')) } }, organization: {
      id: 'o-1', managementAccountId: '999999999999', policies: [scp('p-full', 'Full', doc(allow('*'))), scp('p-iam', 'Protect IAM', doc(deny('iam:*')))],
      root: { id: 'r-1', name: 'Root', policies: ['p-full'], accounts: [{ id: A, policies }, { id: B, policies: [] }] },
    } });
    expect(between(org(['p-iam', 'p-full']), org(['p-full', 'p-iam'])).changes).toEqual([]);
    const opened = between(org(['p-iam', 'p-full']), org(['p-full']));
    expect(opened.changes.map((c) => c.title)).toEqual(['Detach Protect IAM from alpha']);
    expect(opened.verdict).toBe('riskier');
  });

  it('tells a trust policy that is missing from one that was removed', () => {
    const before = environment({ roles: { app: {} } });
    const after = environment({ roles: { app: {} } });
    after.principals.set(role('app'), { ...after.principals.get(role('app'))!, trust: null });
    expect(compare(inspect(before), inspect(after)).changes).toMatchObject([{ title: 'The trust policy of app is not in the second snapshot', commands: [] }]);
  });
});

describe('a pull request comment', () => {
  it('mentions new access, new permissions and what may stop working', () => {
    const before = environment({ accounts: [A], users: { eve: { policy: doc(allow('sqs:*')) } }, resources: [data('confidential')] });
    before.usage.set(user('eve'), { actions: {}, resources: {}, uncertain: ['sqs:*'] });
    const after = environment({ accounts: [A], users: { eve: { policy: doc(allow('s3:PutObject')) } }, resources: [data('confidential')], policies: { unused: doc(allow('s3:*')) } });
    after.usage = before.usage;
    const text = comparisonMarkdown(compare(inspect(before), inspect(after)));
    expect(text).toContain('- eve → data: none → write');
    expect(text).toContain('new `s3:PutObject`');
    expect(text).toContain(`- \`sqs:*\` for \`${user('eve')}\`, possibly in use`);
    expect(text).toContain('Create managed policy unused');
    expect(text).not.toContain(managed('unused'));
  });
});
