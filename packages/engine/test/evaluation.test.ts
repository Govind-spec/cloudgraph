import { describe, expect, it } from 'vitest';
import { Authorizer, baseState } from '../src/policy/authorizer.ts';
import type { RawStatement } from '../src/policy/document.ts';
import { A, B, allow, decide, deny, doc, environment, managed, organization, role, trust, user, verdict } from './helpers.ts';

const BUCKET = 'arn:aws:s3:::data';
const OBJECT = 'arn:aws:s3:::data/report.csv';

describe('identity policies', () => {
  it('denies by default', () => expect(verdict(doc(allow('s3:ListBucket')), 's3:GetObject', OBJECT)).toBe('deny'));
  it('matches actions case-insensitively', () => expect(verdict(doc(allow('S3:getobject')), 's3:GetObject', OBJECT)).toBe('allow'));
  it('matches resources case-sensitively', () => expect(verdict(doc(allow('s3:GetObject', 'arn:aws:s3:::DATA/*')), 's3:GetObject', OBJECT)).toBe('deny'));
  it('lets an explicit deny win over any allow', () => {
    expect(verdict(doc(allow('*'), deny('s3:*', 'arn:aws:s3:::data/*')), 's3:GetObject', OBJECT)).toBe('deny');
  });
  it('treats NotAction in an Allow as everything else', () => {
    const p = doc({ Effect: 'Allow', NotAction: 'iam:*', Resource: '*' });
    expect(verdict(p, 's3:GetObject', OBJECT)).toBe('allow');
    expect(verdict(p, 'iam:CreateUser', user('x'))).toBe('deny');
  });
  it('treats NotResource in a Deny as everything else', () => {
    const p = doc(allow('s3:*'), { Effect: 'Deny', Action: 's3:*', NotResource: ['arn:aws:s3:::data', 'arn:aws:s3:::data/*'] });
    expect(verdict(p, 's3:GetObject', OBJECT)).toBe('allow');
    expect(verdict(p, 's3:GetObject', 'arn:aws:s3:::other/x')).toBe('deny');
  });
  it('requires a wildcard resource for actions without resource-level permissions', () => {
    expect(verdict(doc(allow('s3:ListAllMyBuckets', 'arn:aws:s3:::data')), 's3:ListAllMyBuckets', '*')).toBe('deny');
    expect(verdict(doc(allow('s3:ListAllMyBuckets')), 's3:ListAllMyBuckets', '*')).toBe('allow');
  });

  it('follows the worked example in the IAM User Guide (Carlos and the logs bucket)', () => {
    const p = doc(
      allow(['s3:GetBucketLocation', 's3:ListAllMyBuckets'], 'arn:aws:s3:::*'),
      allow('s3:*', ['arn:aws:s3:::carlos/*', 'arn:aws:s3:::carlos']),
      deny('s3:*', 'arn:aws:s3:::*log*'),
    );
    expect(verdict(p, 's3:PutObject', 'arn:aws:s3:::carlos/x')).toBe('allow');
    expect(verdict(p, 's3:PutObject', 'arn:aws:s3:::carlos-logs/x')).toBe('deny');
  });

  it('collects policies from groups', () => {
    const env = environment({
      users: { bob: { groups: ['devs'] } },
      groups: { devs: { attached: ['read'] } },
      policies: { read: doc(allow('s3:GetObject')) },
    });
    expect(decide(env, user('bob'), 's3:GetObject', OBJECT).verdict).toBe('allow');
  });
});

describe('policy variables', () => {
  const home = doc(allow('s3:*', 'arn:aws:s3:::data/home/${aws:username}/*'));
  it('substitutes the caller name', () => {
    expect(verdict(home, 's3:GetObject', 'arn:aws:s3:::data/home/alice/x')).toBe('allow');
    expect(verdict(home, 's3:GetObject', 'arn:aws:s3:::data/home/bob/x')).toBe('deny');
  });
  it('matches nothing when the variable has no value', () => {
    const env = environment({ roles: { r: { policy: home } } });
    expect(decide(env, role('r'), 's3:GetObject', 'arn:aws:s3:::data/home/x/y').verdict).toBe('deny');
  });
  it('does not turn NotResource into a match for everything when the variable has no value', () => {
    // Found by tools/crosscheck: AWS treats the statement as invalid for the request.
    const p = doc({ Effect: 'Allow', Action: 's3:GetObject', NotResource: 'arn:aws:s3:::data/${aws:username}/*' });
    const env = environment({ roles: { r: { policy: p } } });
    expect(decide(env, role('r'), 's3:GetObject', OBJECT).verdict).toBe('deny');
  });
  it('uses the default value when a tag is missing', () => {
    const p = doc(allow('s3:GetObject', "arn:aws:s3:::data-${aws:PrincipalTag/team, 'company-wide'}/*"));
    const env = environment({ users: { a: { policy: p }, b: { policy: p, tags: { team: 'yellow' } } } });
    expect(decide(env, user('a'), 's3:GetObject', 'arn:aws:s3:::data-company-wide/x').verdict).toBe('allow');
    expect(decide(env, user('b'), 's3:GetObject', 'arn:aws:s3:::data-yellow/x').verdict).toBe('allow');
    expect(decide(env, user('b'), 's3:GetObject', 'arn:aws:s3:::data-company-wide/x').verdict).toBe('deny');
  });
  it('are literal text before policy language version 2012-10-17', () => {
    const old = { Version: '2008-10-17', Statement: home.Statement };
    expect(verdict(old, 's3:GetObject', 'arn:aws:s3:::data/home/alice/x')).toBe('deny');
  });
  it('treats wildcards inside substituted values as literal characters', () => {
    const p = doc(allow('s3:GetObject', 'arn:aws:s3:::data/${aws:PrincipalTag/prefix}/x'));
    const env = environment({ users: { a: { policy: p, tags: { prefix: '*' } } } });
    expect(decide(env, user('a'), 's3:GetObject', 'arn:aws:s3:::data/secret/x').verdict).toBe('deny');
  });
  it('supports ${*} as an escaped asterisk', () => {
    const p = doc(allow('s3:GetObject', 'arn:aws:s3:::data/${*}'));
    expect(verdict(p, 's3:GetObject', 'arn:aws:s3:::data/*x')).toBe('deny');
  });
});

describe('condition operators', () => {
  const when = (Condition: RawStatement['Condition'], context: Record<string, string | string[] | null>): string =>
    verdict(doc(allow('s3:GetObject', '*', { Condition })), 's3:GetObject', OBJECT, context);

  it.each<[string, RawStatement['Condition'], Record<string, string | string[] | null>, boolean]>([
    ['StringEquals', { StringEquals: { 'x:k': ['a', 'b'] } }, { 'x:k': 'b' }, true],
    ['StringEquals is case-sensitive', { StringEquals: { 'x:k': 'a' } }, { 'x:k': 'A' }, false],
    ['StringEquals treats * literally', { StringEquals: { 'x:k': 'a*' } }, { 'x:k': 'ab' }, false],
    ['StringEquals, key absent', { StringEquals: { 'x:k': 'a' } }, { 'x:k': null }, false],
    ['StringNotEquals', { StringNotEquals: { 'x:k': ['a', 'b'] } }, { 'x:k': 'b' }, false],
    ['StringNotEquals, key absent', { StringNotEquals: { 'x:k': 'a' } }, { 'x:k': null }, true],
    ['StringEqualsIgnoreCase', { StringEqualsIgnoreCase: { 'x:k': 'PreProd' } }, { 'x:k': 'preprod' }, true],
    ['StringLike', { StringLike: { 'x:k': 'repo:org/*:ref:refs/heads/main' } }, { 'x:k': 'repo:org/app:ref:refs/heads/main' }, true],
    ['StringNotLike', { StringNotLike: { 'x:k': 'a*' } }, { 'x:k': 'abc' }, false],
    ['StringEqualsIfExists, key absent', { StringEqualsIfExists: { 'x:k': 'a' } }, { 'x:k': null }, true],
    ['StringEqualsIfExists, key present', { StringEqualsIfExists: { 'x:k': 'a' } }, { 'x:k': 'b' }, false],
    ['NumericLessThanEquals', { NumericLessThanEquals: { 's3:max-keys': '10' } }, { 's3:max-keys': '10' }, true],
    ['NumericLessThan', { NumericLessThan: { 's3:max-keys': '10' } }, { 's3:max-keys': '10' }, false],
    ['DateGreaterThan', { DateGreaterThan: { 'x:t': '2020-01-01T00:00:01Z' } }, { 'x:t': '2024-01-01T00:00:00Z' }, true],
    ['Bool', { Bool: { 'x:b': 'true' } }, { 'x:b': 'True' }, true],
    ['Bool false, key absent', { Bool: { 'x:b': 'false' } }, { 'x:b': null }, false],
    ['BoolIfExists false, key absent', { BoolIfExists: { 'x:b': 'false' } }, { 'x:b': null }, true],
    ['IpAddress in range', { IpAddress: { 'x:ip': '203.0.113.0/24' } }, { 'x:ip': '203.0.113.9' }, true],
    ['IpAddress out of range', { IpAddress: { 'x:ip': '203.0.113.0/24' } }, { 'x:ip': '198.51.100.1' }, false],
    ['IpAddress without prefix is /32', { IpAddress: { 'x:ip': '203.0.113.9' } }, { 'x:ip': '203.0.113.10' }, false],
    ['IpAddress IPv6', { IpAddress: { 'x:ip': '2001:db8:1234:5678::/64' } }, { 'x:ip': '2001:db8:1234:5678::1' }, true],
    ['NotIpAddress', { NotIpAddress: { 'x:ip': '203.0.113.0/24' } }, { 'x:ip': '198.51.100.1' }, true],
    ['ArnLike', { ArnLike: { 'x:arn': 'arn:aws:sns:*:111111111111:*' } }, { 'x:arn': 'arn:aws:sns:us-east-1:111111111111:topic' }, true],
    ['ArnLike compares components separately', { ArnLike: { 'x:arn': 'arn:aws:sns:*:topic' } }, { 'x:arn': 'arn:aws:sns:us-east-1:111111111111:topic' }, false],
    ['ArnEquals behaves like ArnLike', { ArnEquals: { 'x:arn': 'arn:aws:iam::*:role/ci-*' } }, { 'x:arn': 'arn:aws:iam::1:role/ci-x' }, true],
    ['Null true, key absent', { Null: { 'x:k': 'true' } }, { 'x:k': null }, true],
    ['Null false, key absent', { Null: { 'x:k': 'false' } }, { 'x:k': null }, false],
    ['ForAllValues, all match', { 'ForAllValues:StringEquals': { 'aws:TagKeys': ['env', 'cost'] } }, { 'aws:TagKeys': ['env', 'cost'] }, true],
    ['ForAllValues, one does not', { 'ForAllValues:StringEquals': { 'aws:TagKeys': ['env', 'cost'] } }, { 'aws:TagKeys': ['env', 'dept'] }, false],
    ['ForAllValues, key absent', { 'ForAllValues:StringEquals': { 'aws:TagKeys': 'env' } }, { 'aws:TagKeys': null }, true],
    ['ForAllValues guarded by Null', { 'ForAllValues:StringEquals': { 'aws:TagKeys': 'env' }, Null: { 'aws:TagKeys': 'false' } }, { 'aws:TagKeys': null }, false],
    ['ForAnyValue', { 'ForAnyValue:StringEquals': { 'aws:TagKeys': 'env' } }, { 'aws:TagKeys': ['dept', 'env'] }, true],
    ['ForAnyValue, key absent', { 'ForAnyValue:StringEquals': { 'aws:TagKeys': 'env' } }, { 'aws:TagKeys': null }, false],
    ['ForAnyValue negated', { 'ForAnyValue:StringNotEquals': { 'aws:TagKeys': 'env' } }, { 'aws:TagKeys': ['env', 'x'] }, true],
    ['ForAllValues negated', { 'ForAllValues:StringNotLike': { 'aws:TagKeys': 'e*' } }, { 'aws:TagKeys': ['x', 'env'] }, false],
    ['several keys are ANDed', { StringEquals: { 'x:a': '1', 'x:b': '2' } }, { 'x:a': '1', 'x:b': '3' }, false],
    ['several operators are ANDed', { StringEquals: { 'x:a': '1' }, Bool: { 'x:b': 'true' } }, { 'x:a': '1', 'x:b': 'true' }, true],
  ])('%s', (_name, condition, context, allowed) => {
    expect(when(condition, context)).toBe(allowed ? 'allow' : 'deny');
  });

  it('rejects unknown operators at load time instead of ignoring the restriction', () => {
    const env = environment({ users: { a: { policy: doc(allow('*', '*', { Condition: { StringMatches: { k: 'v' } } })) } } });
    expect(env.warnings.join()).toContain('unknown condition operator');
    expect(decide(env, user('a'), 's3:GetObject', OBJECT).verdict).toBe('deny');
  });
});

describe('unknown context', () => {
  const mfa = { Bool: { 'aws:MultiFactorAuthPresent': 'true' } };

  it('reports what the caller would need', () => {
    const env = environment({ users: { a: { policy: doc(allow('iam:*', '*', { Condition: mfa })) } } });
    const d = decide(env, user('a'), 'iam:CreateUser', user('x'));
    expect(d.verdict).toBe('conditional');
    expect(d.requirements).toEqual([{ key: 'aws:MultiFactorAuthPresent', value: 'true', control: 'environment' }]);
  });

  it('allows outright when only request parameters under the caller’s control matter', () => {
    const p = doc(allow('ec2:RunInstances', '*', { Condition: { StringEquals: { 'ec2:InstanceType': 't3.micro' } } }));
    const env = environment({ users: { a: { policy: p } } });
    const d = decide(env, user('a'), 'ec2:RunInstances', '*');
    expect(d.verdict).toBe('allow');
    expect(d.requirements).toEqual([{ key: 'ec2:InstanceType', value: 't3.micro', control: 'caller' }]);
  });

  it('proves contradictory conditions unsatisfiable', () => {
    const p = doc(
      allow('s3:GetObject', '*', { Condition: { IpAddress: { 'aws:SourceIp': '203.0.113.0/24' } } }),
      deny('s3:GetObject', '*', { Condition: { NotIpAddress: { 'aws:SourceIp': '192.0.2.0/24' } } }),
    );
    const env = environment({ users: { a: { policy: p } } });
    expect(decide(env, user('a'), 's3:GetObject', OBJECT)).toMatchObject({ verdict: 'deny', code: 'CONDITIONS_CONFLICT' });
  });

  it('finds the overlap of nested network ranges', () => {
    const p = doc(
      allow('s3:GetObject', '*', { Condition: { IpAddress: { 'aws:SourceIp': '10.0.0.0/8' } } }),
      deny('s3:GetObject', '*', { Condition: { IpAddress: { 'aws:SourceIp': '10.0.0.0/9' } } }),
    );
    const env = environment({ users: { a: { policy: p } } });
    const d = decide(env, user('a'), 's3:GetObject', OBJECT);
    expect(d.requirements).toEqual([{ key: 'aws:SourceIp', value: '10.128.0.0', control: 'environment' }]);
  });

  it('finds values that satisfy several constraints on one key', () => {
    // Found by tools/crosscheck: neither "CLI" nor "clx", the obvious candidates, satisfies both.
    const both = { StringEqualsIgnoreCase: { 'x:k': 'CLI' }, StringLike: { 'x:k': 'cl?' } };
    const env = environment({ users: { a: { policy: doc(allow('s3:GetObject', '*', { Condition: both })) } } });
    expect(decide(env, user('a'), 's3:GetObject', OBJECT).requirements).toEqual([{ key: 'x:k', value: 'clI', control: 'environment' }]);
    const suffix = doc(
      allow('s3:GetObject', '*', { Condition: { StringLike: { 'x:k': 'team-*' } } }),
      deny('s3:GetObject', '*', { Condition: { StringNotLike: { 'x:k': '*-prod' } } }),
    );
    expect(verdict(suffix, 's3:GetObject', OBJECT)).toBe('conditional');
  });

  it('evaluates a conditional deny against an ordinary attacker instead of assuming it always applies', () => {
    const p = doc(allow('s3:GetObject'), deny('s3:GetObject', '*', { Condition: { Bool: { 'aws:SecureTransport': 'false' } } }));
    expect(verdict(p, 's3:GetObject', OBJECT)).toBe('allow');
  });

  it('compares two context keys through a policy variable (ABAC)', () => {
    const p = doc(allow('ec2:StartInstances', '*', { Condition: { StringEquals: { 'aws:ResourceTag/team': '${aws:PrincipalTag/team}' } } }));
    const arn = `arn:aws:ec2:us-east-1:${A}:instance/i-1`;
    const env = environment({
      users: { a: { policy: p, tags: { team: 'pay' } }, b: { policy: p, tags: { team: 'ops' } } },
      resources: [{ arn, tags: { team: 'pay' } }],
    });
    expect(decide(env, user('a'), 'ec2:StartInstances', arn).verdict).toBe('allow');
    expect(decide(env, user('b'), 'ec2:StartInstances', arn).verdict).toBe('deny');
  });
});

describe('permissions boundaries', () => {
  const env = environment({
    users: { u: { policy: doc(allow('*')), boundary: 'limit' } },
    roles: { r: { policy: doc(allow('*')), boundary: 'limit' } },
    policies: { limit: doc(allow('s3:*'), deny('s3:DeleteBucket')) },
    resources: [
      { arn: 'arn:aws:sqs:us-east-1:111111111111:named-user', policy: doc({ Effect: 'Allow', Action: 'sqs:*', Resource: '*', Principal: { AWS: user('u') } }) },
      { arn: 'arn:aws:sqs:us-east-1:111111111111:named-role', policy: doc({ Effect: 'Allow', Action: 'sqs:*', Resource: '*', Principal: { AWS: role('r') } }) },
      { arn: 'arn:aws:sqs:us-east-1:111111111111:anyone', policy: doc({ Effect: 'Allow', Action: 'sqs:*', Resource: '*', Principal: '*' }) },
    ],
  });
  const sqs = (name: string): string => `arn:aws:sqs:us-east-1:111111111111:${name}`;

  it('intersect with identity policies', () => {
    expect(decide(env, user('u'), 's3:GetObject', OBJECT).verdict).toBe('allow');
    expect(decide(env, user('u'), 'ec2:RunInstances', '*')).toMatchObject({ verdict: 'deny', code: 'BOUNDARY_NO_ALLOW' });
    expect(decide(env, user('u'), 's3:DeleteBucket', BUCKET)).toMatchObject({ code: 'EXPLICIT_DENY', blockedBy: 'boundary' });
  });
  it('do not limit a resource policy that names the user', () => {
    expect(decide(env, user('u'), 'sqs:SendMessage', sqs('named-user')).verdict).toBe('allow');
  });
  it('do limit a resource policy that names the role', () => {
    expect(decide(env, role('r'), 'sqs:SendMessage', sqs('named-role')).verdict).toBe('deny');
  });
  it('do not limit a wildcard principal', () => {
    expect(decide(env, role('r'), 'sqs:SendMessage', sqs('anyone')).verdict).toBe('allow');
  });
  it('fail closed when the boundary document is missing', () => {
    const broken = environment({ users: { u: { policy: doc(allow('*')), boundary: 'gone' } } });
    expect(broken.warnings.join()).toContain('was not collected');
    expect(decide(broken, user('u'), 's3:GetObject', OBJECT).verdict).toBe('deny');
  });
});

describe('service control policies', () => {
  const admin = { users: { a: { policy: doc(allow('*')) } } };

  it('must allow at every level of the hierarchy', () => {
    const env = environment({ ...admin, organization: organization({ s3only: doc(allow('s3:*')) }, { ou: ['s3only'] }) });
    expect(decide(env, user('a'), 's3:GetObject', OBJECT).verdict).toBe('allow');
    expect(decide(env, user('a'), 'iam:CreateUser', user('x'))).toMatchObject({ verdict: 'deny', code: 'SCP_NO_ALLOW' });
  });
  it('are a union within one level', () => {
    const env = environment({ ...admin, organization: organization({ s3: doc(allow('s3:*')), iam: doc(allow('iam:*')) }, { ou: ['s3', 'iam'] }) });
    expect(decide(env, user('a'), 'iam:CreateUser', user('x')).verdict).toBe('allow');
  });
  it('never grant anything', () => {
    const env = environment({ users: { a: {} }, organization: organization({}, {}) });
    expect(decide(env, user('a'), 's3:GetObject', OBJECT).verdict).toBe('deny');
  });
  it('do not apply to the management account', () => {
    const env = environment({ ...admin, organization: organization({ none: doc(deny('*')) }, { root: ['full', 'none'] }, { management: A, member: B }) });
    expect(decide(env, user('a'), 's3:GetObject', OBJECT).verdict).toBe('allow');
  });
  it('limit same-account access granted by a resource policy', () => {
    const env = environment({
      users: { a: {} },
      resources: [{ arn: BUCKET, policy: doc({ Effect: 'Allow', Principal: { AWS: user('a') }, Action: 's3:GetObject', Resource: `${BUCKET}/*` }) }],
      organization: organization({ nos3: doc(deny('s3:*')) }, { ou: ['full', 'nos3'] }),
    });
    expect(decide(env, user('a'), 's3:GetObject', OBJECT)).toMatchObject({ verdict: 'deny', blockedBy: 'scp' });
  });
  it('restrict regions through aws:RequestedRegion', () => {
    const scp = doc({ Effect: 'Deny', NotAction: ['iam:*', 'sts:*'], Resource: '*', Condition: { StringNotEquals: { 'aws:RequestedRegion': ['us-east-1'] } } });
    const env = environment({ ...admin, organization: organization({ region: scp }, { root: ['full', 'region'] }) });
    expect(decide(env, user('a'), 'lambda:InvokeFunction', `arn:aws:lambda:eu-west-1:${A}:function:f`).verdict).toBe('deny');
    expect(decide(env, user('a'), 'lambda:InvokeFunction', `arn:aws:lambda:us-east-1:${A}:function:f`).verdict).toBe('allow');
  });
});

describe('resource control policies', () => {
  const env = environment({
    users: { insider: { policy: doc(allow('s3:*')) } },
    resources: [{ arn: BUCKET, policy: doc({ Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: `${BUCKET}/*` }) }],
    organization: organization({}, {}, {
      rcps: { perimeter: doc({ Effect: 'Deny', Principal: '*', Action: 's3:*', Resource: '*', Condition: { StringNotEqualsIfExists: { 'aws:PrincipalOrgID': 'o-test' }, BoolIfExists: { 'aws:PrincipalIsAWSService': 'false' } } }) },
    }),
  });
  const input = { ...env };
  it('are parsed but only take effect where attached', () => {
    expect(new Authorizer(input).decide({ subject: { type: 'anonymous' }, action: 's3:GetObject', resource: OBJECT }).verdict).toBe('allow');
  });
  it('stop outsiders but not members of the organization', () => {
    const org = organization({}, { ou: ['full', 'perimeter'] }, {
      rcps: { perimeter: doc({ Effect: 'Deny', Principal: '*', Action: 's3:*', Resource: '*', Condition: { StringNotEqualsIfExists: { 'aws:PrincipalOrgID': 'o-test' } } }) },
    });
    const guarded = environment({
      users: { insider: { policy: doc(allow('s3:*')) } },
      resources: [{ arn: BUCKET, policy: doc({ Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: `${BUCKET}/*` }) }],
      organization: org,
    });
    expect(new Authorizer(guarded).decide({ subject: { type: 'anonymous' }, action: 's3:GetObject', resource: OBJECT })).toMatchObject({ verdict: 'deny', blockedBy: 'rcp' });
    expect(decide(guarded, user('insider'), 's3:GetObject', OBJECT).verdict).toBe('allow');
  });
});

describe('cross-account access', () => {
  const theirs = 'arn:aws:s3:::theirs';
  const env = (identity: RawStatement[], resource: RawStatement[] | null) =>
    environment({
      roles: { demo: { policy: doc(...identity) } },
      resources: [{ arn: theirs, account: B, policy: resource ? doc(...resource) : null }],
    });
  const grant: RawStatement = { Effect: 'Allow', Principal: { AWS: role('demo') }, Action: 's3:GetObject', Resource: `${theirs}/*` };

  it('needs both sides to allow', () => {
    expect(decide(env([allow('s3:*')], [grant]), role('demo'), 's3:GetObject', `${theirs}/x`).verdict).toBe('allow');
    expect(decide(env([allow('s3:*')], null), role('demo'), 's3:GetObject', `${theirs}/x`)).toMatchObject({ verdict: 'deny', code: 'RESOURCE_NO_ALLOW' });
    expect(decide(env([], [grant]), role('demo'), 's3:GetObject', `${theirs}/x`)).toMatchObject({ verdict: 'deny', code: 'IDENTITY_NO_ALLOW' });
  });
  it('accepts a grant to the whole account as delegation', () => {
    const toAccount = { ...grant, Principal: { AWS: `arn:aws:iam::${A}:root` } };
    expect(decide(env([allow('s3:GetObject')], [toAccount]), role('demo'), 's3:GetObject', `${theirs}/x`).verdict).toBe('allow');
  });
});

describe('role trust policies', () => {
  const roles = (t: ReturnType<typeof trust>) => environment({ users: { a: {}, b: { policy: doc(allow('sts:AssumeRole')) } }, roles: { target: { trust: t } } });
  it('are sufficient when they name a principal of the same account', () => {
    expect(decide(roles(trust({ AWS: user('a') })), user('a'), 'sts:AssumeRole', role('target')).verdict).toBe('allow');
  });
  it('delegate to identity policies when they name the account', () => {
    const env = roles(trust({ AWS: `arn:aws:iam::${A}:root` }));
    expect(decide(env, user('a'), 'sts:AssumeRole', role('target')).verdict).toBe('deny');
    expect(decide(env, user('b'), 'sts:AssumeRole', role('target')).verdict).toBe('allow');
  });
  it('are mandatory: identity permissions alone are not enough', () => {
    expect(decide(roles(trust({ Service: 'ec2.amazonaws.com' })), user('b'), 'sts:AssumeRole', role('target'))).toMatchObject({ verdict: 'deny', code: 'RESOURCE_NO_ALLOW' });
  });
  it('do not apply to IAM actions on the role', () => {
    const env = environment({ users: { a: { policy: doc(allow('iam:GetRole')) } }, roles: { target: {} } });
    expect(decide(env, user('a'), 'iam:GetRole', role('target')).verdict).toBe('allow');
  });
});

describe('KMS key policies', () => {
  const key = `arn:aws:kms:us-east-1:${A}:key/k`;
  const env = (policy: RawStatement[] | undefined) =>
    environment({ users: { a: { policy: doc(allow('kms:*')) }, b: {} }, resources: [{ arn: key, ...(policy ? { policy: doc(...policy) } : {}) }] });
  it('must take part: IAM permissions alone do not open a key', () => {
    expect(decide(env([{ Effect: 'Allow', Principal: { AWS: user('b') }, Action: 'kms:Decrypt', Resource: '*' }]), user('a'), 'kms:Decrypt', key).verdict).toBe('deny');
  });
  it('can delegate to IAM through the account principal', () => {
    const e = env([{ Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${A}:root` }, Action: 'kms:*', Resource: '*' }]);
    expect(decide(e, user('a'), 'kms:Decrypt', key).verdict).toBe('allow');
    expect(decide(e, user('b'), 'kms:Decrypt', key).verdict).toBe('deny');
  });
  it('are assumed to be the default when not collected', () => {
    expect(decide(env(undefined), user('a'), 'kms:Decrypt', key).verdict).toBe('allow');
  });
});

describe('questions about resources that do not exist yet', () => {
  const any = `arn:aws:lambda:us-east-1:${A}:function:*`;
  it('finds the slice of names a scoped policy allows', () => {
    const env = environment({ users: { a: { policy: doc(allow('lambda:CreateFunction', `arn:aws:lambda:*:${A}:function:dev-*`)) } } });
    const d = decide(env, user('a'), 'lambda:CreateFunction', any);
    expect(d.verdict).toBe('allow');
    expect(d.resource).toMatch(/function:dev-/);
  });
  it('intersects identity policy and boundary scopes', () => {
    const env = environment({
      users: { a: { policy: doc(allow('lambda:CreateFunction', `arn:aws:lambda:*:${A}:function:*-api`)), boundary: 'b' } },
      policies: { b: doc(allow('lambda:*', `arn:aws:lambda:*:${A}:function:team-*`)) },
    });
    const d = decide(env, user('a'), 'lambda:CreateFunction', any);
    expect(d.verdict).toBe('allow');
    expect(d.resource).toMatch(/function:team-.*-api$/);
  });
  it('finds the gap left by a Deny with NotResource', () => {
    const env = environment({
      users: { a: { policy: doc(allow('lambda:*'), { Effect: 'Deny', Action: 'lambda:*', NotResource: `arn:aws:lambda:*:${A}:function:sandbox-*` }) } },
    });
    expect(decide(env, user('a'), 'lambda:CreateFunction', any).resource).toContain('sandbox-');
  });
  it('answers no when every name is denied', () => {
    const env = environment({ users: { a: { policy: doc(allow('lambda:*'), deny('lambda:CreateFunction')) } } });
    expect(decide(env, user('a'), 'lambda:CreateFunction', any).verdict).toBe('deny');
  });
});

describe('explanations', () => {
  it('name the layer and the statement that decided', () => {
    const env = environment({
      users: { a: { policy: doc(allow('s3:*')) } },
      organization: organization({ lock: doc(deny('s3:DeleteBucket', '*', { Sid: 'ProtectBuckets' })) }, { ou: ['full', 'lock'] }),
    });
    const principal = env.principals.get(user('a'));
    const { decision, layers } = new Authorizer(env).explain({ subject: { type: 'principal', state: baseState(principal!) }, action: 's3:DeleteBucket', resource: BUCKET });
    expect(decision.blockers[0]?.statement.sid).toBe('ProtectBuckets');
    expect(decision.blockers[0]?.target).toBe('Workloads');
    expect(layers.map((l) => [l.layer, l.outcome])).toEqual([
      ['explicit-deny', 'fail'],
      ['scp', 'pass'],
      ['resource', 'not-applicable'],
      ['identity', 'pass'],
      ['boundary', 'not-applicable'],
    ]);
  });
  it('cover managed policy names', () => {
    const env = environment({ users: { a: { attached: ['reader'] } }, policies: { reader: doc(allow('s3:GetObject')) } });
    expect(decide(env, user('a'), 's3:GetObject', OBJECT).grants[0]?.statement.policy).toMatchObject({ id: managed('reader'), name: 'reader' });
  });
});
