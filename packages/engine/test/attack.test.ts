import { describe, expect, it } from 'vitest';
import { AttackEngine, type Path } from '../src/attack/engine.ts';
import type { Environment } from '../src/model/types.ts';
import { baseState, type Subject } from '../src/policy/authorizer.ts';
import { A, B, allow, deny, doc, environment, managed, organization, role, trust, user } from './helpers.ts';

const ADMIN = doc(allow('*'));
const adminPath = (env: Environment, start: string | Subject, account = A): Path | undefined => {
  const subject: Subject = typeof start === 'string' ? { type: 'principal', state: baseState(env.principals.get(start)!) } : start;
  return new AttackEngine(env).explore(subject).paths.find((p) => p.goal.type === 'admin' && p.goal.account === account);
};
const techniques = (p: Path | undefined): string[] | null => (p ? p.steps.map((s) => s.technique) : null);

describe('self escalation', () => {
  it('finds each way of rewriting one’s own permissions', () => {
    const cases: [string, string[]][] = [
      ['iam:PutUserPolicy', ['put-user-policy']],
      ['iam:AttachUserPolicy', ['attach-user-policy']],
    ];
    for (const [action, expected] of cases) {
      const env = environment({ users: { eve: { policy: doc(allow(action, user('eve'))) } } });
      expect(techniques(adminPath(env, user('eve')))).toEqual(expected);
    }
  });

  it('is not fooled by a boundary that caps the result', () => {
    const spec = { users: { eve: { policy: doc(allow('iam:PutUserPolicy', user('eve'))), boundary: 'cap' } } };
    const capped = environment({ ...spec, policies: { cap: doc(allow(['s3:*', 'iam:PutUserPolicy'])) } });
    expect(adminPath(capped, user('eve'))).toBeUndefined();
  });

  it('chains removing the boundary with rewriting the policy', () => {
    const env = environment({
      users: { eve: { policy: doc(allow(['iam:PutUserPolicy', 'iam:DeleteUserPermissionsBoundary'], user('eve'))), boundary: 'cap' } },
      policies: { cap: doc(allow(['s3:*', 'iam:*'])) },
    });
    expect(techniques(adminPath(env, user('eve')))?.sort()).toEqual(['put-user-policy', 'remove-boundary']);
  });

  it('is not fooled by an SCP that caps the result', () => {
    const env = environment({
      users: { eve: { policy: doc(allow('iam:PutUserPolicy', user('eve'))) } },
      organization: organization({ noiam: doc(deny('iam:*', '*', { Condition: { StringNotLike: { 'aws:PrincipalArn': 'arn:aws:iam::*:role/deploy' } } })) }, { ou: ['full', 'noiam'] }),
    });
    expect(adminPath(env, user('eve'))).toBeUndefined();
  });

  it('is not reassured by an SCP that only takes away part of the power', () => {
    for (const actions of [['iam:AttachRolePolicy', 'iam:PassRole', 'iam:CreateRole'], ['ec2:*', 'lambda:*'], ['s3:*', 'secretsmanager:*']]) {
      const env = environment({
        users: { eve: { policy: doc(allow('iam:PutUserPolicy', user('eve'))) }, boss: { policy: ADMIN } },
        organization: organization({ some: doc(deny(actions)) }, { ou: ['full', 'some'] }),
      });
      expect(techniques(adminPath(env, user('eve')))).toEqual(['put-user-policy']);
      expect(new AttackEngine(env).isAdmin(env.principals.get(user('boss'))!)).toBe('full');
    }
  });

  it('respects a restriction on which policies may be attached', () => {
    const only = (arn: string) => doc(allow('iam:AttachUserPolicy', user('eve'), { Condition: { ArnEquals: { 'iam:PolicyARN': arn } } }));
    const policies = { reader: doc(allow('s3:GetObject')), boss: ADMIN };
    expect(adminPath(environment({ users: { eve: { policy: only(managed('reader')) } }, policies }), user('eve'))).toBeUndefined();
    expect(techniques(adminPath(environment({ users: { eve: { policy: only(managed('boss')) } }, policies }), user('eve')))).toEqual(['attach-user-policy']);
  });

  it('uses a dormant policy version', () => {
    const env = environment({
      users: { eve: { attached: ['tools'] } },
      policies: { tools: { default: 'v2', versions: { v1: ADMIN, v2: doc(allow('iam:SetDefaultPolicyVersion', managed('tools'))) } } },
    });
    expect(techniques(adminPath(env, user('eve')))).toEqual(['set-default-policy-version']);
  });

  it('joins a more privileged group', () => {
    const env = environment({
      users: { eve: { policy: doc(allow('iam:AddUserToGroup')) } },
      groups: { admins: { policy: ADMIN } },
    });
    expect(techniques(adminPath(env, user('eve')))).toEqual(['add-user-to-group']);
  });
});

describe('lateral movement', () => {
  it('changes one principal and exploits it through another', () => {
    // eve can edit the role but not assume it; the helper role can assume it but not edit it.
    const env = environment({
      users: { eve: { policy: doc(allow('iam:PutRolePolicy', role('target')), allow('sts:AssumeRole', role('helper'))) } },
      roles: {
        helper: { trust: trust({ AWS: user('eve') }) },
        target: { trust: trust({ AWS: role('helper') }) },
      },
    });
    expect(techniques(adminPath(env, user('eve')))).toEqual(['put-role-policy', 'assume-role', 'assume-role']);
  });

  it('does not combine permissions held by different principals into one request', () => {
    // PassRole and CreateFunction must be held by the same identity.
    const env = environment({
      users: { eve: { policy: doc(allow('sts:AssumeRole')) } },
      roles: {
        passer: { trust: trust({ AWS: user('eve') }), policy: doc(allow('iam:PassRole')) },
        builder: { trust: trust({ AWS: user('eve') }), policy: doc(allow('lambda:*')) },
        boss: { trust: trust({ Service: 'lambda.amazonaws.com' }), policy: ADMIN },
      },
    });
    expect(adminPath(env, user('eve'))).toBeUndefined();
  });

  it('follows PassRole only to roles that trust the service', () => {
    const spec = (service: string) =>
      environment({
        users: { eve: { policy: doc(allow(['iam:PassRole', 'lambda:CreateFunction', 'lambda:InvokeFunction'])) } },
        roles: { boss: { trust: trust({ Service: service }), policy: ADMIN } },
      });
    expect(techniques(adminPath(spec('lambda.amazonaws.com'), user('eve')))).toEqual(['passrole-lambda']);
    expect(adminPath(spec('ec2.amazonaws.com'), user('eve'))).toBeUndefined();
  });

  it('honours iam:PassedToService', () => {
    const env = (service: string) =>
      environment({
        users: { eve: { policy: doc(allow('iam:PassRole', '*', { Condition: { StringEquals: { 'iam:PassedToService': service } } }), allow('lambda:*')) } },
        roles: { boss: { trust: trust({ Service: ['lambda.amazonaws.com', 'ec2.amazonaws.com'] }), policy: ADMIN } },
      });
    expect(adminPath(env('ec2.amazonaws.com'), user('eve'))).toBeUndefined();
    expect(adminPath(env('lambda.amazonaws.com'), user('eve'))).toBeDefined();
  });

  it('knows that a minted access key cannot satisfy MFA', () => {
    const spec = (Condition?: Record<string, Record<string, string>>) =>
      environment({
        users: { eve: { policy: doc(allow('iam:CreateAccessKey')) }, boss: {} },
        roles: { root: { trust: trust({ AWS: user('boss') }, Condition ? { Condition } : {}), policy: ADMIN } },
      });
    expect(techniques(adminPath(spec(), user('eve')))).toEqual(['create-access-key', 'assume-role']);
    expect(adminPath(spec({ Bool: { 'aws:MultiFactorAuthPresent': 'true' } }), user('eve'))).toBeUndefined();
  });

  it('takes over running compute', () => {
    const env = environment({
      users: { eve: { policy: doc(allow('lambda:UpdateFunctionCode')) } },
      roles: { boss: { trust: trust({ Service: 'lambda.amazonaws.com' }), policy: ADMIN } },
      resources: [{ arn: `arn:aws:lambda:us-east-1:${A}:function:f`, role: role('boss') }],
    });
    expect(techniques(adminPath(env, user('eve')))).toEqual(['hijack-lambda']);
  });

  it('crosses accounts after taking over the first one', () => {
    const env = environment({
      users: { eve: { policy: doc(allow('iam:PutUserPolicy', user('eve'))) } },
      roles: {
        pipeline: { trust: trust({ Service: 'codebuild.amazonaws.com' }), policy: doc(allow('sts:AssumeRole', role('deploy', B))) },
        deploy: { account: B, trust: trust({ AWS: role('pipeline') }), policy: ADMIN },
      },
    });
    expect(techniques(adminPath(env, user('eve'), B))).toEqual(['put-user-policy', 'admin-takeover', 'assume-role']);
  });
});

describe('delegated administration', () => {
  const guard = 'delegate-boundary';
  const delegate = doc(
    allow(['iam:CreateRole', 'iam:PutRolePolicy', 'iam:AttachRolePolicy'], '*', { Condition: { StringEquals: { 'iam:PermissionsBoundary': managed(guard) } } }),
  );
  const boundary = (...extra: Parameters<typeof doc>) => doc(allow(['s3:*', 'lambda:*', 'iam:*', 'sts:*']), ...extra);

  it('is safe when created roles carry a boundary that protects itself', () => {
    const env = environment({
      users: { lead: { policy: delegate, boundary: guard } },
      policies: {
        [guard]: doc(
          allow(['s3:*', 'lambda:*', 'sts:*']),
          allow(['iam:CreateRole', 'iam:PutRolePolicy', 'iam:AttachRolePolicy'], '*', { Condition: { StringEquals: { 'iam:PermissionsBoundary': managed(guard) } } }),
        ),
      },
    });
    expect(adminPath(env, user('lead'))).toBeUndefined();
  });

  it('is broken when the boundary lets roles drop it', () => {
    const env = environment({ users: { lead: { policy: delegate, boundary: guard } }, policies: { [guard]: boundary() } });
    expect(techniques(adminPath(env, user('lead')))).toContain('create-principal');
  });
});

describe('sensitive data', () => {
  const bucket = 'arn:aws:s3:::cards';
  const key = `arn:aws:kms:us-east-1:${A}:key/cards`;
  const spec = (statements: Parameters<typeof doc>, keyUser: string) =>
    environment({
      users: { eve: { policy: doc(...statements) } },
      resources: [
        { arn: bucket, sensitivity: 'restricted', kmsKey: key, policy: null },
        { arn: key, type: 'kms:key', policy: doc({ Effect: 'Allow', Principal: { AWS: keyUser }, Action: 'kms:*', Resource: '*' }) },
      ],
    });
  const reads = (env: Environment): boolean =>
    new AttackEngine(env).explore({ type: 'principal', state: baseState(env.principals.get(user('eve'))!) }).paths.some((p) => p.goal.type === 'data');

  it('needs the KMS key as well as the object', () => {
    expect(reads(spec([allow('s3:GetObject')], `arn:aws:iam::${A}:root`))).toBe(false);
    expect(reads(spec([allow(['s3:GetObject', 'kms:Decrypt'])], `arn:aws:iam::${A}:root`))).toBe(true);
    expect(reads(spec([allow(['s3:GetObject', 'kms:Decrypt'])], role('vault')))).toBe(false);
  });
});

describe('outsiders', () => {
  const provider = `arn:aws:iam::${A}:oidc-provider/token.actions.githubusercontent.com`;
  const claims = { 'token.actions.githubusercontent.com:sub': 'repo:attacker/x:ref:refs/heads/main', 'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com' };
  const env = (Condition: Record<string, Record<string, string>>) =>
    environment({
      roles: { ci: { policy: ADMIN, trust: doc({ Effect: 'Allow', Action: 'sts:AssumeRoleWithWebIdentity', Principal: { Federated: provider }, Condition }) } },
    });
  it('can use an OIDC trust that forgets to check the subject', () => {
    const aud = { StringEquals: { 'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com' } };
    expect(adminPath(env(aud), { type: 'federated', provider, claims })).toBeDefined();
    expect(adminPath(env({ ...aud, StringLike: { 'token.actions.githubusercontent.com:sub': 'repo:acme/*' } }), { type: 'federated', provider, claims })).toBeUndefined();
  });
});
