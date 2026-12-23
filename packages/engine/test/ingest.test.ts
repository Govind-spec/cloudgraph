import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { buildGraph, ingest, IngestError, inspect, parseEnvironment, plan, SCENARIOS, type Bundle } from '../src/index.ts';
import { A, allow, doc, managed, role, trust, user } from './helpers.ts';

const bundle = (account: Partial<Bundle['accounts'][number]> = {}, rest: Partial<Bundle> = {}): Bundle => ({
  format: 'cloudgraph/v1', name: 'test', asOf: '2026-06-01T00:00:00Z',
  accounts: [{ id: A, name: 'alpha', authorizationDetails: { UserDetailList: [], RoleDetailList: [], GroupDetailList: [], Policies: [] }, ...account }], ...rest,
});
const roles = (...names: string[]): Bundle['accounts'][number]['authorizationDetails'] => ({
  RoleDetailList: names.map((RoleName) => ({ RoleName, Arn: role(RoleName), AssumeRolePolicyDocument: trust({ Service: 'ec2.amazonaws.com' }) })),
});

describe('reading a snapshot', () => {
  it.each([
    ['text that is not JSON', '{', /Not valid JSON/],
    ['another kind of file', '{"Vpcs": []}', /Unrecognized file/],
    ['null', 'null', /Expected a JSON object/],
    ['a newer format', '{"format": "cloudgraph/v9"}', /Unsupported format "cloudgraph\/v9"/],
    ['no accounts', JSON.stringify({ ...bundle(), accounts: [] }), /has no accounts/],
    ['a bad date', JSON.stringify({ ...bundle(), asOf: 'yesterday' }), /ISO 8601/],
    ['a bad account ID', JSON.stringify(bundle({ id: '12' })), /accounts\[0\]\.id must be an AWS account ID/],
    ['a bad resource', JSON.stringify(bundle({ resources: [{ arn: 'my-bucket' }] })), /accounts\[0\]\.resources\[0\]\.arn must be an ARN/],
    ['authorization details without identities', '{"UserDetailList": [], "RoleDetailList": []}', /no users or roles/],
  ])('refuses %s, and says why', (_, text, message) => expect(() => parseEnvironment(text)).toThrow(message));

  it('reads the plain output of the AWS CLI, with URL-encoded policies', () => {
    const encoded = encodeURIComponent(JSON.stringify(doc(allow('iam:PutUserPolicy'))));
    const env = parseEnvironment(JSON.stringify({ UserDetailList: [{ UserName: 'ana', Arn: user('ana'), UserPolicyList: [{ PolicyName: 'p', PolicyDocument: encoded }] }], RoleDetailList: [] }));
    expect(inspect(env).analysis.findings.some((f) => f.goal?.type === 'admin')).toBe(true);
  });

  it('says so when a policy cannot be read, and goes on with the others', () => {
    const env = ingest(bundle({ authorizationDetails: { UserDetailList: [{ UserName: 'ana', Arn: user('ana'), UserPolicyList: [
      { PolicyName: 'broken', PolicyDocument: '{"Version": "2012-10-17", "Statement": [{"Effect": "Permit"}]}' },
      { PolicyName: 'fine', PolicyDocument: doc(allow('s3:GetObject')) },
    ] }] } }));
    expect(env.principals.get(user('ana'))?.inline.map((p) => p.ref.name)).toEqual(['fine']);
    expect(env.warnings).toEqual([expect.stringContaining('Ignored policy broken')]);
  });

  it('reports what the snapshot refers to but does not contain', () => {
    const env = ingest(bundle({ authorizationDetails: { UserDetailList: [{ UserName: 'ana', Arn: user('ana'), GroupList: ['staff'], AttachedManagedPolicies: [{ PolicyName: 'gone', PolicyArn: managed('gone') }] }] } }));
    expect(env.warnings.join('\n')).toMatch(/group staff, which is not in the snapshot/);
    expect(env.warnings.join('\n')).toContain('gone');
  });

  it('reads MFA and key ages from the credential report, for every legal user name', () => {
    const names = ['ana', 'li,wei', 'o+x=y@z'];
    const csv = ['user,arn,password_enabled,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_2_active',
      ...names.map((n) => (n.includes(',') ? `"${n}","${user(n)}"` : `${n},${user(n)}`) + ',true,false,true,2026-01-01T00:00:00Z,N/A,false')].join('\n');
    const env = ingest(bundle({ credentialReport: csv, authorizationDetails: { UserDetailList: names.map((UserName) => ({ UserName, Arn: user(UserName) })) } }));
    for (const n of names) expect(env.principals.get(user(n))?.credentials, n).toEqual({ console: true, mfa: false, accessKeys: [{ active: true, createdAt: '2026-01-01T00:00:00Z' }] });
  });

  it('takes sensitivity from the snapshot, then from a tag, then from the type', () => {
    const at = (name: string): string => `arn:aws:s3:::${name}`;
    const env = ingest(bundle({ resources: [
      { arn: at('a'), sensitivity: 'restricted', tags: { DataClassification: 'public' } }, { arn: at('b'), tags: { 'data-classification': 'Confidential' } },
      { arn: at('c') }, { arn: at('d'), tags: { data_classification: 'spicy' } }, { arn: `arn:aws:secretsmanager:us-east-1:${A}:secret:x` },
    ] }));
    expect([...env.resources.values()].map((r) => r.sensitivity)).toEqual(['restricted', 'confidential', 'internal', 'internal', 'confidential']);
    expect(env.warnings).toEqual([expect.stringContaining('unknown sensitivity "spicy"')]);
  });

  it('refuses an organization tree that is nested without end', () => {
    const nested = (depth: number): string => `{"id":"ou","name":"ou","policies":[],"units":[${depth ? nested(depth - 1) : ''}]}`;
    const file = (depth: number): string => JSON.stringify({ ...bundle({ authorizationDetails: roles('app') }), organization: { id: 'o-1', managementAccountId: A, policies: [] } }).replace(/\}\}$/, `,"root":${nested(depth)}}}`);
    expect(parseEnvironment(file(5)).principals.size).toBe(1);
    expect(() => parseEnvironment(file(3000))).toThrow(/at most 20 levels deep/);
  });

  it('reads a file that starts with a byte order mark', () => {
    expect(parseEnvironment(`\uFEFF${JSON.stringify(bundle({ authorizationDetails: roles('app') }))}`).principals.has(role('app'))).toBe(true);
  });

  it.each<[string, Bundle, RegExp]>([
    ['what the collector could not read', bundle({ authorizationDetails: roles('app') }, { warnings: ['no luck'] }), /^no luck$/],
    ['a policy without statements', bundle({ authorizationDetails: { ...roles(), UserDetailList: [{ UserName: 'ana', Arn: user('ana'), UserPolicyList: [{ PolicyName: 'p', PolicyDocument: {} as never }] }] } }), /no statement/i],
    ['a statement with a null part', bundle({ authorizationDetails: { ...roles(), UserDetailList: [{ UserName: 'ana', Arn: user('ana'), UserPolicyList: [{ PolicyName: 'p', PolicyDocument: doc({ ...allow('s3:*'), Condition: null as never }) }] }] } }), /null/],
    ['an identity that is listed twice', bundle({ authorizationDetails: { RoleDetailList: [...roles('app').RoleDetailList ?? [], { ...roles('app').RoleDetailList![0]!, AssumeRolePolicyDocument: trust({ AWS: '*' }) }] } }), /twice|more than once/],
    ['another partition', bundle({ authorizationDetails: { RoleDetailList: [{ ...roles('app').RoleDetailList![0]!, Arn: role('app').replace('arn:aws:', 'arn:aws-us-gov:') }] } }), /aws-us-gov.*not supported/],
    ['a list that was cut off', bundle({ authorizationDetails: { ...roles('app'), IsTruncated: true } }), /truncated|incomplete|cut off/i],
    ['a credential report that is still encoded', bundle({ authorizationDetails: roles('app'), credentialReport: Buffer.from('user,arn').toString('base64') }), /credential report/i],
    ['a policy whose default version is missing', bundle({ authorizationDetails: { ...roles(), UserDetailList: [{ UserName: 'ana', Arn: user('ana'), AttachedManagedPolicies: [{ PolicyName: 'P', PolicyArn: managed('P') }] }], Policies: [{ PolicyName: 'P', Arn: managed('P'), DefaultVersionId: 'v2', PolicyVersionList: [{ VersionId: 'v1', IsDefaultVersion: false, Document: doc(allow('*')) }] }] } }), /document was not collected/],
  ])('warns about %s', (_, input, message) => expect(ingest(input).warnings).toEqual(expect.arrayContaining([expect.stringMatching(message)])));

  it('does not take missing usage data for a lack of use', () => {
    const used = (usage: object): Bundle => bundle({ authorizationDetails: roles('app'), lastAccessed: { [role('app')]: usage as never } });
    const uncertain = (usage: object): string[] | undefined => ingest(used(usage)).usage.get(role('app'))?.uncertain;
    expect(uncertain({ actions: {} })).toEqual(['iam:PassRole']); // AWS never records it
    expect(uncertain({ actions: { 'iam:PassRole': '2026-05-01T00:00:00Z' } })).toEqual([]);
    expect(uncertain({ actions: {}, uncertain: [] })).toEqual([]);
    // The answer of get-service-last-accessed-details as it is would otherwise read as "nothing was used".
    expect(() => parseEnvironment(JSON.stringify(used({ JobStatus: 'COMPLETED', ServicesLastAccessed: [] })))).toThrow(/lastAccessed.*actions/);
  });

  it('tells an inline policy named "trust" from the trust policy', () => {
    const [app] = roles('app').RoleDetailList!;
    const env = ingest(bundle({ authorizationDetails: { RoleDetailList: [{ ...app!, RolePolicyList: [{ PolicyName: 'trust', PolicyDocument: doc(allow('s3:*')) }] }] } }));
    const it = env.principals.get(role('app'))!;
    expect(it.inline[0]?.ref.name).toBe('trust');
    expect(it.inline[0]?.ref.id).not.toBe(it.trust?.ref.id);
  });

  it('analyzes a damaged snapshot or refuses it with a reason, and never crashes', async () => {
    const junk = fc.constantFrom<unknown>(undefined, null, 0, -1, '', 'x', [], {}, [null], true, '*', 'arn:aws:iam::1:x', '${aws:username}', { a: null });
    let refused = 0;
    await fc.assert(fc.property(fc.constantFrom(...SCENARIOS), fc.array(fc.tuple(fc.nat(), junk), { minLength: 1, maxLength: 3 }), (scenario, damage) => {
      const copy = JSON.parse(JSON.stringify(scenario.vulnerable)) as Record<string, unknown>;
      const slots: [Record<string, unknown>, string][] = [];
      const collect = (value: unknown): void => {
        if (value && typeof value === 'object') for (const [k, v] of Object.entries(value)) { slots.push([value as Record<string, unknown>, k]); collect(v); }
      };
      collect(copy);
      for (const [n, value] of damage) { const [holder, key] = slots[n % slots.length] as [Record<string, unknown>, string]; holder[key] = value; }
      try {
        const start = inspect(parseEnvironment(JSON.stringify(copy)));
        buildGraph(start);
        plan(start);
      } catch (error) {
        if (!(error instanceof IngestError)) throw error;
        refused++;
      }
    }), { numRuns: 1500 });
    expect(refused).toBeGreaterThan(100);
  });

  it('inherits guardrails along the organization tree', () => {
    const scp = { id: 'p-1', name: 'no-ec2', type: 'SERVICE_CONTROL_POLICY' as const, document: doc({ Effect: 'Deny', Action: 'ec2:*', Resource: '*' }) };
    const env = ingest(bundle({ authorizationDetails: roles('app') }, { organization: {
      id: 'o-1', managementAccountId: '999999999999', policies: [scp],
      root: { id: 'r-1', name: 'Root', policies: ['p-1', 'p-404'], units: [{ id: 'ou-1', name: 'Prod', policies: [], accounts: [{ id: A, policies: [] }, { id: '222222222222', policies: [] }] }] },
    } }));
    expect(env.accounts.get(A)).toMatchObject({ orgPath: 'o-1/r-1/ou-1/', isManagement: false, scps: [{ target: 'Root' }] });
    expect(env.warnings).toEqual(expect.arrayContaining([expect.stringContaining('p-404 is not defined'), expect.stringContaining('222222222222 is in the organization tree but was not collected')]));
  });
});
