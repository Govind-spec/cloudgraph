/**
 * Paths that only appear when several permissions are combined, and look-alikes next to them that are contained.
 * Most cases come from an independent review of the engine that tried to make it say "safe" when it is not.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { AttackEngine } from '../src/attack/engine.ts';
import { DATA_ACCESS, HIJACK_RULES, KEY_CONTROL, PASS_ROLE_RULES, TECHNIQUES } from '../src/attack/techniques.ts';
import { findAction } from '../src/catalog/catalog.ts';
import { inspect } from '../src/findings/analyze.ts';
import type { Environment } from '../src/model/types.ts';
import { baseState } from '../src/policy/authorizer.ts';
import type { RawStatement } from '../src/policy/document.ts';
import { A, B, allow, deny, doc, environment, managed, organization, role, trust, user, type Spec } from './helpers.ts';

const ADMIN = doc(allow('*'));
const ADMIN_POLICY = 'arn:aws:iam::aws:policy/AdministratorAccess';
const BUCKET = 'arn:aws:s3:::data';
const KEY = `arn:aws:kms:us-east-1:${A}:key/k`;
const EVE = user('eve');
const STRANGER = '333333333333';
const mfa = { Condition: { Bool: { 'aws:MultiFactorAuthPresent': 'true' } } };
const attaching = (operator: string, arn: string): Partial<RawStatement> => ({ Condition: { [operator]: { 'iam:PolicyARN': arn } } });
const boss = (service: string): NonNullable<Spec['roles']> => ({ boss: { trust: trust({ Service: service }), policy: ADMIN } });

/** How `start` becomes administrator of an account, as a list of techniques, or null. */
function route(env: Environment, start = EVE, account = A): string[] | null {
  const engine = new AttackEngine(env);
  const { paths } = engine.explore({ type: 'principal', state: engine.initialState(env.principals.get(start)!) });
  const path = paths.find((p) => p.goal.type === 'admin' && p.goal.account === account);
  return path ? path.steps.map((s) => s.technique) : null;
}
const reads = (env: Environment, start = EVE): string[] | null => {
  const engine = new AttackEngine(env);
  const { paths } = engine.explore({ type: 'principal', state: engine.initialState(env.principals.get(start)!) });
  return paths.find((p) => p.goal.type === 'data')?.steps.map((s) => s.technique) ?? null;
};
const eve = (...statements: RawStatement[]): Spec => ({ users: { eve: { policy: doc(...statements) } } });
const rules = (env: Environment): string[] => inspect(env).analysis.findings.map((f) => f.rule);

describe('guardrails that sound stronger than they are', () => {
  const cannotAttachAdmin = deny('iam:Attach*Policy', '*', attaching('ArnEquals', ADMIN_POLICY));

  it('forbidding one policy leaves every other way to write the same permissions', () => {
    const guarded = { organization: organization({ g: doc(cannotAttachAdmin) }, { ou: ['full', 'g'] }) };
    expect(route(environment({ ...eve(allow('iam:PutUserPolicy', EVE)), ...guarded }))).toEqual(['put-user-policy']);
    // IAMFullAccess exists in every account, whether or not the snapshot mentions it.
    expect(route(environment({ ...eve(allow('iam:AttachUserPolicy', EVE)), ...guarded }))).toEqual(['attach-user-policy', 'attach-user-policy']);
    expect(route(environment(eve(allow('iam:AttachUserPolicy', EVE), cannotAttachAdmin)))).toEqual(['attach-user-policy', 'attach-user-policy']);
    expect(route(environment(eve(allow(['iam:CreateRole', 'iam:CreatePolicy', 'iam:AttachRolePolicy']), cannotAttachAdmin)))).toEqual(['create-principal', 'attach-role-policy']);
  });

  it('a region lock applies to regions, not to administrators', () => {
    const lock = doc({ Effect: 'Deny', NotAction: ['iam:*', 'sts:*', 's3:*'], Resource: '*', Condition: { StringNotEquals: { 'aws:RequestedRegion': ['eu-west-1'] } } });
    const env = environment({ users: { boss: { policy: ADMIN } }, organization: organization({ lock }, { ou: ['full', 'lock'] }) });
    expect(new AttackEngine(env).isAdmin(env.principals.get(user('boss'))!)).toBe('full');
  });

  it('a Deny in a policy that its subject can replace or delete is no Deny', () => {
    const inside = deny(['iam:CreateRole', 'sts:AssumeRole', 'secretsmanager:*']);
    expect(route(environment(eve(allow('iam:PutUserPolicy', EVE), inside)))).toEqual(['put-user-policy']);
    expect(route(environment(eve(allow('iam:AttachUserPolicy', EVE), deny('iam:*', '*', { Condition: { StringNotEquals: { 'aws:RequestTag/x': 'y' } } }))))).toBeNull();
  });

  it('a mandatory boundary has to be one that caps something and stays', () => {
    const create = (operator: string, boundary: string, also: string[] = []): Environment => environment({
      ...eve(allow('iam:CreateRole', '*', { Condition: { [operator]: { 'iam:PermissionsBoundary': boundary } } }), allow(['iam:AttachRolePolicy', ...also])),
      policies: { cap: doc(allow('s3:*')), 'boundary-loose': ADMIN, 'boundary-tight': doc(allow('s3:*')) },
    });
    expect(route(create('StringEquals', managed('cap')))).toBeNull();
    expect(route(create('StringEquals', managed('cap'), ['iam:DeleteRolePermissionsBoundary']))).toEqual(['create-principal', 'attach-role-policy', 'remove-boundary']);
    expect(route(create('ArnLike', managed('boundary-*')))).toEqual(['create-principal', 'attach-role-policy']);
    expect(route(create('ArnLike', managed('boundary-tight*')))).toBeNull();
    expect(route(create('ArnLike', managed('boundary-tight*'), ['iam:CreatePolicy']))).toEqual(['create-principal', 'attach-role-policy']);
  });

  it('an exemption by name belongs to whoever can create that name', () => {
    const exempt = doc(deny('iam:Attach*', '*', { Condition: { ArnNotLike: { 'aws:PrincipalArn': 'arn:aws:iam::*:role/secops-*' } } }), deny('iam:Put*', '*', { Condition: { ArnNotLike: { 'aws:PrincipalArn': 'arn:aws:iam::*:role/secops-*' } } }));
    const guarded = { organization: organization({ exempt }, { ou: ['full', 'exempt'] }) };
    expect(new AttackEngine(environment({ users: { eve: { policy: ADMIN } }, ...guarded })).isAdmin(environment({ users: { eve: { policy: ADMIN } }, ...guarded }).principals.get(EVE)!)).toBe('full');
  });
});

describe('combinations', () => {
  it('of groups, policies and memberships', () => {
    expect(route(environment({ users: { eve: {} }, groups: { admins: { policy: ADMIN } }, roles: { ops: { trust: trust({ AWS: EVE }), policy: doc(allow('iam:AddUserToGroup')) } } }))).toEqual(['assume-role', 'add-user-to-group']);
    expect(route(environment({ ...eve(allow(['iam:AddUserToGroup', 'iam:PutGroupPolicy'])), groups: { devs: {} } }))?.sort()).toEqual(['add-user-to-group', 'put-group-policy']);
    const only = allow('iam:AttachUserPolicy', EVE, attaching('ArnEquals', managed('P')));
    const policies = { P: doc(allow('s3:ListBucket')) };
    expect(route(environment({ ...eve(only), policies }))).toBeNull();
    expect(route(environment({ ...eve(only, allow('iam:CreatePolicyVersion', managed('P'))), policies }))?.sort()).toEqual(['attach-user-policy', 'create-policy-version']);
    expect(route(environment(eve(allow('iam:AttachUserPolicy', EVE, attaching('ArnLike', managed('app-*'))), allow('iam:CreatePolicy'))))).toEqual(['attach-user-policy']);
  });

  it('of calls that must all accept the same new name', () => {
    const lambda = (name: string): string => `arn:aws:lambda:us-east-1:${A}:function:${name}`;
    expect(route(environment(eve(allow('iam:CreateRole'), allow('iam:AttachRolePolicy', role('app-*')))))).toEqual(['create-principal', 'attach-role-policy']);
    expect(route(environment(eve(allow('iam:CreateRole', role('web-*')), allow('iam:AttachRolePolicy', role('app-*')))))).toBeNull();
    const start = (create: string, invoke: string): Environment => environment({ ...eve(allow('iam:PassRole'), allow('lambda:CreateFunction', lambda(create)), allow('lambda:InvokeFunction', lambda(invoke))), roles: boss('lambda.amazonaws.com') });
    expect(route(start('*', 'dev-*'))).toEqual(['passrole-lambda']);
    expect(route(start('prod-*', 'dev-*'))).toBeNull();
  });

  it('of tags chosen at creation and tags required afterwards', () => {
    const tagged = (value: string): Environment => environment({
      users: { eve: { tags: { team: 'red' }, policy: doc(
        allow('iam:PassRole'),
        allow('lambda:CreateFunction', '*', { Condition: { StringEquals: { 'aws:RequestTag/team': '${aws:PrincipalTag/team}' } } }),
        allow('lambda:InvokeFunction', '*', { Condition: { StringEquals: { 'aws:ResourceTag/team': value } } }),
      ) } },
      roles: boss('lambda.amazonaws.com'),
    });
    expect(route(tagged('${aws:PrincipalTag/team}'))).toEqual(['passrole-lambda']);
  });

  it('of a new user and a key for it', () => {
    const path = `arn:aws:iam::${A}:user/app/*`;
    expect(route(environment(eve(allow(['iam:CreateUser', 'iam:AttachUserPolicy', 'iam:CreateAccessKey'], path))))).toEqual(['create-principal', 'attach-user-policy']);
    expect(route(environment(eve(allow(['iam:CreateUser', 'iam:AttachUserPolicy'], path))))).toBeNull();
  });

  it('of taking over a user and registering a device in its name', () => {
    const enroll = doc(allow(['iam:CreateVirtualMFADevice', 'iam:EnableMFADevice'], ['arn:aws:iam::*:mfa/*', 'arn:aws:iam::*:user/${aws:username}']));
    const start = (policy: typeof enroll): Environment => environment({
      users: { eve: { policy: doc(allow('iam:CreateAccessKey', user('victim'))) }, victim: { policy } },
      roles: { root: { trust: trust({ AWS: user('victim') }, mfa), policy: ADMIN } },
    });
    expect(route(start(enroll))).toEqual(['create-access-key', 'enroll-mfa', 'assume-role']);
    expect(route(start(doc(allow('s3:ListAllMyBuckets'))))).toBeNull();
  });

  it('of the whole first account and whoever the second one trusts', () => {
    const start = (who: string, extra: Partial<RawStatement> = {}): Environment => environment({
      users: { eve: { policy: ADMIN }, bob: {} },
      roles: { ci: {}, prod: { account: B, trust: trust({ AWS: who }, extra), policy: ADMIN } },
    });
    expect(route(start(role('ci')), EVE, B)).toEqual(['admin-takeover', 'assume-role']);
    expect(route(start(user('bob'), mfa), EVE, B)).toEqual(['admin-takeover', 'assume-role']);
    expect(route(start(role('ci'), mfa), EVE, B)).toBeNull();
  });

  it('of tags on identities and policies that trust them', () => {
    const tier = { Condition: { StringEquals: { 'aws:PrincipalTag/tier': 'admin' } } };
    expect(route(environment(eve(allow('iam:TagUser', EVE), allow('*', '*', tier))))).toEqual(['tag-principal']);
    expect(route(environment(eve(allow('*', '*', tier))))).toBeNull();
    expect(route(environment(eve(allow('iam:TagUser', EVE, { Condition: { StringNotEquals: { 'aws:RequestTag/tier': 'admin' } } }), allow('*', '*', tier))))).toBeNull();
  });
});

describe('services', () => {
  it('accepts regional names of a service, and resources outside the home region', () => {
    expect(route(environment({ ...eve(allow('iam:PassRole'), allow('states:*')), roles: boss('states.us-east-1.amazonaws.com') }))).toEqual(['passrole-stepfunctions']);
    expect(route(environment({ ...eve(allow('iam:PassRole'), allow('lambda:*', `arn:aws:lambda:eu-west-1:${A}:function:*`)), roles: boss('lambda.amazonaws.com') }))).toEqual(['passrole-lambda']);
    const instance = { arn: `arn:aws:ec2:eu-west-1:${A}:instance/i-1`, role: role('boss') };
    const send = (region: string): Environment => environment({ ...eve(allow('ssm:SendCommand', [`arn:aws:ssm:${region}::document/AWS-RunShellScript`, `arn:aws:ec2:${region}:*:instance/*`])), roles: { boss: { policy: ADMIN } }, resources: [instance] });
    expect(route(send('eu-west-1'))).toEqual(['hijack-instance-command']);
    expect(route(send('eu-north-1'))).toBeNull();
  });

  it('takes over functions through their own policy, also from another account', () => {
    const f = (principal: string) => [{ arn: `arn:aws:lambda:us-east-1:${A}:function:f`, role: role('boss'), policy: doc({ Effect: 'Allow', Principal: { AWS: principal }, Action: ['lambda:UpdateFunctionCode', 'lambda:InvokeFunction'], Resource: '*' }) }];
    expect(route(environment({ users: { eve: {} }, roles: boss('lambda.amazonaws.com'), resources: f(EVE) }))).toEqual(['hijack-lambda']);
    const abroad = { eve: { account: B, policy: doc(allow('lambda:*')) } };
    expect(route(environment({ users: abroad, roles: boss('lambda.amazonaws.com'), resources: f(`arn:aws:iam::${B}:root`) }), user('eve', B))).toEqual(['hijack-lambda']);
    expect(route(environment({ users: abroad, roles: boss('lambda.amazonaws.com'), resources: f(EVE) }), user('eve', B))).toBeNull();
  });

  it.each([
    ['cloudformation.amazonaws.com', ['cloudformation:CreateChangeSet', 'cloudformation:ExecuteChangeSet'], 'passrole-cloudformation'],
    ['glue.amazonaws.com', ['glue:UpdateJob', 'glue:StartJobRun'], 'passrole-glue-update'],
    ['glue.amazonaws.com', ['glue:CreateSession', 'glue:RunStatement'], 'passrole-glue-job'],
    ['bedrock-agentcore.amazonaws.com', ['bedrock-agentcore:CreateCodeInterpreter', 'bedrock-agentcore:StartCodeInterpreterSession', 'bedrock-agentcore:InvokeCodeInterpreter'], 'passrole-agentcore'],
    ['bedrock-agentcore.amazonaws.com', ['bedrock-agentcore:CreateBrowser', 'bedrock-agentcore:StartBrowserSession', 'bedrock-agentcore:ConnectBrowserAutomationStream'], 'passrole-agentcore'],
    ['emr-serverless.amazonaws.com', ['emr-serverless:CreateApplication', 'emr-serverless:StartJobRun'], 'passrole-analytics'],
    ['omics.amazonaws.com', ['omics:CreateWorkflow', 'omics:StartRun'], 'passrole-analytics'],
    ['gamelift.amazonaws.com', ['gamelift:CreateBuild', 'gamelift:RequestUploadCredentials', 'gamelift:CreateFleet'], 'passrole-gamelift'],
    ['ec2.amazonaws.com', ['imagebuilder:CreateComponent', 'imagebuilder:CreateImageRecipe', 'imagebuilder:CreateInfrastructureConfiguration', 'imagebuilder:CreateImage'], 'passrole-imagebuilder'],
  ])('passes a role to %s with %j', (service, actions, technique) => {
    const env = (list: string[]): Environment => environment({ ...eve(allow(['iam:PassRole', ...list])), roles: boss(service), resources: [{ arn: `arn:aws:glue:us-east-1:${A}:job/j` }] });
    expect(route(env(actions))).toEqual([technique]);
    expect(route(env(actions.slice(0, 1)))).toBeNull();
  });

  it.each([
    ['lambda:UpdateFunctionConfiguration', 'lambda', 'function:f', 'hijack-lambda-layer'],
    ['ec2-instance-connect:SendSSHPublicKey', 'ec2', 'instance/i-1', 'hijack-instance-ssh'],
    ['glue:UpdateDevEndpoint', 'glue', 'devEndpoint/d', 'hijack-glue-endpoint'],
    ['apprunner:UpdateService', 'apprunner', 'service/web/1', 'hijack-apprunner'],
    ['batch:SubmitJob', 'batch', 'job-definition/nightly', 'hijack-batch-job'],
    ['bedrock-agentcore:InvokeAgentRuntimeCommand', 'bedrock-agentcore', 'runtime/r', 'hijack-agentcore'],
  ])('runs code through %s', (action, service, resource, technique) => {
    expect(route(environment({ ...eve(allow(action)), roles: { boss: { policy: ADMIN } }, resources: [{ arn: `arn:aws:${service}:us-east-1:${A}:${resource}`, role: role('boss') }] }))).toEqual([technique]);
  });

  it('respects a resource control policy that keeps services from assuming roles', () => {
    const rcps = { rcp: doc({ Effect: 'Deny', Principal: '*', Action: 'sts:AssumeRole', Resource: '*', Condition: { Bool: { 'aws:PrincipalIsAWSService': 'true' } } }) };
    const spec = { ...eve(allow(['iam:PassRole', 'lambda:CreateFunction', 'lambda:InvokeFunction'])), roles: boss('lambda.amazonaws.com') };
    expect(route(environment(spec))).toEqual(['passrole-lambda']);
    expect(route(environment({ ...spec, organization: organization({}, { ou: ['full', 'rcp'] }, { rcps }) }))).toBeNull();
  });
});

describe('data', () => {
  it.each([
    ['ssm:GetParametersByPath', `arn:aws:ssm:us-east-1:${A}:parameter/prod/db`],
    ['ssm:GetParameterHistory', `arn:aws:ssm:us-east-1:${A}:parameter/prod/db`],
    ['dynamodb:BatchGetItem', `arn:aws:dynamodb:us-east-1:${A}:table/t`],
    ['s3:GetObjectVersion', BUCKET],
  ])('is readable with only %s', (action, arn) => {
    expect(reads(environment({ ...eve(allow(action)), resources: [{ arn, sensitivity: 'restricted', policy: null }] }))).toEqual(['read-data']);
  });

  it('is readable by whoever decides about the key', () => {
    const spec = (...actions: string[]): Spec => ({
      ...eve(allow('s3:GetObject')),
      resources: [
        { arn: BUCKET, sensitivity: 'restricted', kmsKey: KEY, policy: null },
        { arn: KEY, type: 'kms:key', policy: doc({ Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${A}:root` }, Action: 'kms:DescribeKey', Resource: '*' }, { Effect: 'Allow', Principal: { AWS: EVE }, Action: actions, Resource: '*' }) },
      ],
    });
    expect(reads(environment(spec('kms:Put*')))).toEqual(['rewrite-resource-policy']);
    expect(reads(environment(spec('kms:CreateGrant')))).toEqual(['rewrite-resource-policy']);
    const contained = environment(spec('kms:Describe*'));
    expect(reads(contained)).toBeNull();
    expect(inspect(contained).analysis.refutations.map((r) => r.kind)).toContain('data');
  });

  it('that everyone in the organization may write to is still a secret to read', () => {
    const drop = doc({ Effect: 'Allow', Principal: '*', Action: 's3:PutObject', Resource: `${BUCKET}/*`, Condition: { StringEquals: { 'aws:PrincipalOrgID': 'o-test' } } });
    expect(reads(environment({ ...eve(allow('s3:GetObject')), resources: [{ arn: BUCKET, sensitivity: 'restricted', policy: drop }], organization: organization({}, {}) }))).toEqual(['read-data']);
  });
});

describe('outsiders', () => {
  const bucket = (statement: Partial<RawStatement>, more: object = {}): Environment =>
    environment({ resources: [{ arn: BUCKET, sensitivity: 'restricted', policy: doc({ Effect: 'Allow', Action: 's3:GetObject', Resource: `${BUCKET}/*`, ...statement } as RawStatement), ...more }] });

  it('choose the name, tags and MFA state of the principal they call with', () => {
    const conditions: NonNullable<RawStatement['Condition']>[] = [
      { ArnLike: { 'aws:PrincipalArn': 'arn:aws:iam::*:role/ci-deployer' } },
      { StringEquals: { 'aws:PrincipalTag/project': 'blue' } },
      { Bool: { 'aws:MultiFactorAuthPresent': 'true' } },
      { Null: { 'aws:PrincipalArn': 'false' } },
    ];
    for (const Condition of conditions) expect(rules(bucket({ Principal: '*', Condition }))).toEqual(['EXP-01']);
    expect(rules(environment({ roles: { ops: { trust: trust({ AWS: '*' }, { Condition: { ArnLike: { 'aws:PrincipalArn': 'arn:aws:iam::*:role/ci-deployer' } } }), policy: ADMIN } } }))).toContain('EXP-02');
  });

  it('can be a single principal of an unknown account', () => {
    expect(rules(environment({ roles: { ops: { trust: trust({ AWS: `arn:aws:iam::${STRANGER}:role/partner` }), policy: ADMIN } } }))).toContain('EXP-02');
    expect(rules(bucket({ Principal: { AWS: `arn:aws:iam::${STRANGER}:user/bob` } }))).toEqual(['EXP-04']);
    expect(rules(bucket({ Principal: '*', Condition: { StringEquals: { 'aws:PrincipalAccount': STRANGER } } }))).toEqual(['EXP-04']);
  });

  it('may only be able to write', () => {
    const { findings, refutations } = inspect(bucket({ Principal: '*', Action: 's3:PutObject' })).analysis;
    expect(findings.map((f) => f.rule)).toEqual(['EXP-01']);
    expect(refutations).toEqual([]);
  });

  it('are kept out by Block Public Access only where S3 considers the policy public', () => {
    const blocked = { blockPublicAccess: true };
    const open = inspect(bucket({ Principal: '*' }, blocked)).analysis;
    expect(open.findings).toEqual([]);
    expect(open.refutations.map((r) => r.kind)).toEqual(['exposure']);
    expect(rules(bucket({ Principal: { AWS: `arn:aws:iam::${STRANGER}:root` } }, blocked))).toEqual(['EXP-04']);
  });

  it('pick the audience of their token', () => {
    const host = 'token.actions.githubusercontent.com';
    const ci = (Condition: RawStatement['Condition']): Environment => environment({
      roles: { ci: { policy: ADMIN, trust: doc({ Effect: 'Allow', Action: 'sts:AssumeRoleWithWebIdentity', Principal: { Federated: `arn:aws:iam::${A}:oidc-provider/${host}` }, Condition } as RawStatement) } },
    });
    expect(rules(ci({ StringEquals: { [`${host}:aud`]: 'https://github.com/acme' } }))).toContain('EXP-03');
    expect(rules(ci({ StringEquals: { [`${host}:aud`]: 'https://github.com/acme' }, StringLike: { [`${host}:sub`]: 'repo:acme/*' } }))).not.toContain('EXP-03');
  });

  it('are not stopped by an external ID that accepts anything', () => {
    const vendor = (Condition: RawStatement['Condition'], who = `arn:aws:iam::${STRANGER}:root`): Environment =>
      environment({ roles: { v: { trust: trust({ AWS: who }, Condition ? { Condition } : {}), policy: doc(allow('s3:*')) } }, intent: { trustedAccounts: [STRANGER] } });
    expect(rules(vendor(undefined))).toContain('EXP-02');
    expect(rules(vendor(undefined, `arn:aws:iam::${STRANGER}:role/vendor`))).toContain('EXP-02');
    expect(rules(vendor({ StringLike: { 'sts:ExternalId': '*' } }))).toContain('EXP-02');
    expect(rules(vendor({ StringEquals: { 'sts:ExternalId': 'f3a1' } }))).not.toContain('EXP-02');
  });
});

describe('false alarms that stay away', () => {
  it('a role session never carries MFA, whoever opened it', () => {
    const adm = (policy: ReturnType<typeof doc>): Environment => environment({ users: { eve: {} }, roles: { adm: { trust: trust({ AWS: EVE }), policy } } });
    expect(route(adm(ADMIN))).toEqual(['assume-role']);
    expect(route(adm(doc(allow('*', '*', mfa))))).toBeNull();
    expect(route(adm(doc(allow('*'), deny('*', '*', { Condition: { BoolIfExists: { 'aws:MultiFactorAuthPresent': 'false' } } }))))).toBeNull();
  });

  it('iam:PolicyARN is not part of a PutUserPolicy request', () => {
    expect(route(environment({ ...eve(allow(['iam:AttachUserPolicy', 'iam:PutUserPolicy'], EVE, attaching('ArnEquals', managed('reader')))), policies: { reader: doc(allow('s3:ListBucket')) } }))).toBeNull();
  });

  it('an administrator needs all of its conditions, not one of them', () => {
    const env = environment({ users: { eve: { policy: doc(allow('iam:*', '*', mfa), allow(['s3:*', 'ec2:*', 'secretsmanager:*', 'lambda:*', 'kms:*', 'sts:*'], '*', { Condition: { IpAddress: { 'aws:SourceIp': '203.0.113.0/24' } } })) } } });
    const { level, requirements } = new AttackEngine(env).admin(baseState(env.principals.get(EVE)!));
    expect(level).toBe('conditional');
    expect(requirements.map((r) => r.key)).toContain('aws:MultiFactorAuthPresent');
  });
});

describe('technique tables', () => {
  it('name actions that exist', () => {
    const calls = [...PASS_ROLE_RULES, ...HIJACK_RULES].flatMap((r) => [...r.calls, ...(r.trigger ?? [])]);
    const reads = Object.values(DATA_ACCESS).flatMap((d) => [...d.read, d.write, ...(d.rewritePolicy ? [d.rewritePolicy] : [])]);
    const unknown = [...calls.map(([action]) => action), ...reads, ...KEY_CONTROL].filter((action) => !findAction(action));
    expect(unknown).toEqual([]);
  });

  it('use every technique, and each reference once', () => {
    const ids = Object.values(TECHNIQUES).flatMap((t) => t.reference);
    expect(ids).toEqual([...new Set(ids)]);
    const source = readFileSync(new URL('../src/attack/engine.ts', import.meta.url), 'utf8');
    const used = new Set<string>([...PASS_ROLE_RULES, ...HIJACK_RULES].map((r) => r.technique));
    expect(Object.keys(TECHNIQUES).filter((id) => !used.has(id) && !source.includes(`'${id}'`) && !/^(put|attach)-(user|role)-policy$/.test(id))).toEqual([]);
  });
});
