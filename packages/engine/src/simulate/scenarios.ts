import type { RuleId } from '../findings/rules.ts';
import type { TechniqueId } from '../attack/techniques.ts';
import type { Bundle, OrganizationInput } from '../model/bundle.ts';
import type { PolicyDocument } from '../policy/document.ts';
import { AccountBuilder, allow, deny, policy, service, trusts } from './builder.ts';

/**
 * Small, self-contained environments, each built around one idea. Every scenario comes in two versions that
 * differ in a single control: in `vulnerable` the finding must be reported, in `safe` it must not be.
 */
export interface Scenario {
  id: string;
  title: string;
  /** What the pair of environments shows. */
  lesson: string;
  /** The one thing that differs. */
  difference: string;
  expect: {
    rule: RuleId;
    /** Name of an identity or resource the finding is about. */
    subject: string;
    /** Techniques along the path, in order. */
    path?: TechniqueId[];
  };
  /** In the safe version, the control that a refutation has to name. */
  refutedBy?: string;
  vulnerable: Bundle;
  safe: Bundle;
}

const AS_OF = '2026-12-01T09:00:00Z';
const DEV = '666666666666';
const PROD = '444444444444';
const SHARED = '333333333333';
const admin: PolicyDocument = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] };

type Setup = (a: Accounts, safe: boolean) => Partial<Pick<Bundle, 'intent' | 'organization'>> | void;
interface Accounts { dev: AccountBuilder; prod: AccountBuilder; shared: AccountBuilder }

function pair(id: string, title: string, lesson: string, difference: string, expect: Scenario['expect'], setup: Setup, refutedBy?: string): Scenario {
  const build = (safe: boolean): Bundle => {
    const accounts: Accounts = {
      dev: new AccountBuilder(DEV, 'development', 'development', AS_OF),
      prod: new AccountBuilder(PROD, 'production', 'production', AS_OF),
      shared: new AccountBuilder(SHARED, 'shared-services', 'shared', AS_OF),
    };
    const extra = setup(accounts, safe) ?? {};
    const used = Object.values(accounts).map((a) => a.build()).filter((a) => a.authorizationDetails.UserDetailList?.length || a.authorizationDetails.RoleDetailList?.length || a.resources?.length);
    return { format: 'cloudgraph/v1', name: `${title} (${safe ? 'safe' : 'vulnerable'})`, asOf: AS_OF, region: 'us-east-1', accounts: used, ...extra };
  };
  return { id, title, lesson, difference, expect, ...(refutedBy ? { refutedBy } : {}), vulnerable: build(false), safe: build(true) };
}

const organization = (accountId: string, policies: OrganizationInput['policies']): OrganizationInput => ({
  id: 'o-scenario', managementAccountId: '111111111111',
  policies: [{ id: 'p-full', name: 'FullAWSAccess', type: 'SERVICE_CONTROL_POLICY', document: admin }, ...policies],
  root: { id: 'r-1', name: 'Root', policies: ['p-full', ...policies.map((p) => p.id)], accounts: [{ id: accountId, policies: ['p-full'] }] },
});

const adminRole = (a: AccountBuilder, name: string, trust: PolicyDocument): string => a.role(name, { trust, attach: [a.awsManaged('AdministratorAccess', admin)] });

export const SCENARIOS: Scenario[] = [
  pair('passrole-lambda', 'Passing an administrator role to a function',
    'Creating a function is harmless, and so is passing a role. Together they hand over every role that Lambda may assume.',
    'iam:PassRole is limited to the role that developers deploy with.',
    { rule: 'ESC-01', subject: 'dana', path: ['passrole-lambda'] },
    ({ dev }, safe) => {
      const automation = adminRole(dev, 'account-automation', service('lambda'));
      const basic = dev.role('lambda-basic', { trust: service('lambda'), inline: { logs: policy(allow('Logs', 'logs:PutLogEvents')) } });
      dev.user('dana', { password: true, mfa: true, inline: { develop: policy(allow('Functions', ['lambda:CreateFunction', 'lambda:InvokeFunction']), allow('Roles', 'iam:PassRole', safe ? basic : '*')) } });
      return { intent: { authorizedAdmins: [automation] } };
    }),

  pair('own-policy-version', 'Rewriting the policy one is attached to',
    'iam:CreatePolicyVersion matters only for policies that are attached to something. On one’s own policy it amounts to administrator access.',
    'The permission covers a different policy that nobody uses.',
    { rule: 'ESC-01', subject: 'priya', path: ['create-policy-version'] },
    ({ prod }, safe) => {
      const own = prod.arn('policy', 'analyst');
      prod.managed('draft', policy(allow('Read', 's3:ListBucket')));
      prod.managed('analyst', policy(allow('Maintain', 'iam:CreatePolicyVersion', safe ? prod.arn('policy', 'draft') : own), allow('Query', 'athena:StartQueryExecution')));
      prod.user('priya', { password: true, mfa: true, attach: [own] });
    }),

  pair('boundary-that-holds', 'Self-managed policies inside a boundary',
    'A user who may write any policy for themselves is not necessarily an administrator. What decides is whether the boundary can be removed.',
    'The boundary denies its own removal.',
    { rule: 'ESC-01', subject: 'jules', path: ['put-user-policy', 'remove-boundary'] },
    ({ dev }, safe) => {
      const boundary = dev.managed('sandbox-boundary', policy(
        allow('Sandbox', ['s3:*', 'logs:*', 'iam:*UserPolicy', 'iam:*PermissionsBoundary']),
        ...(safe ? [deny('Keep', 'iam:*PermissionsBoundary')] : []),
      ));
      dev.user('jules', { password: true, mfa: true, boundary, inline: { own: policy(allow('Own', ['iam:PutUserPolicy', 'iam:DeleteUserPermissionsBoundary'], dev.arn('user', '${aws:username}'))) } });
    }, 'Permissions boundary'),

  pair('scp-that-holds', 'An escalation that an SCP stops',
    'The identity policy looks the same in both versions. Only the organization knows the difference.',
    'An SCP reserves permission changes for a deployment role.',
    { rule: 'ESC-01', subject: 'ops-runner', path: ['attach-role-policy'] },
    ({ prod }, safe) => {
      prod.role('ops-runner', { trust: service('ec2'), inline: { roles: policy(allow('Roles', 'iam:AttachRolePolicy')) } });
      return {
        organization: organization(PROD, safe ? [{
          id: 'p-iam', name: 'reserve-iam-changes', type: 'SERVICE_CONTROL_POLICY',
          document: policy(deny('ReserveIam', ['iam:Attach*', 'iam:Put*', 'iam:Create*'], '*', { ArnNotLike: { 'aws:PrincipalArn': 'arn:aws:iam::*:role/iam-deployment' } })),
        }] : []),
      };
    }, 'Service control policy'),

  pair('github-oidc-prefix', 'A trust policy one character too short',
    '"repo:acme*" matches acme/app and also acme-evil/app, an organization that anyone can register.',
    'The pattern ends the organization name with a slash.',
    { rule: 'EXP-03', subject: 'ci-deploy' },
    ({ prod }, safe) => {
      const role = prod.role('ci-deploy', {
        trust: trusts({ Federated: `arn:aws:iam::${PROD}:oidc-provider/token.actions.githubusercontent.com` }, { StringEquals: { 'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com' }, StringLike: { 'token.actions.githubusercontent.com:sub': safe ? 'repo:acme/*' : 'repo:acme*' } }, 'sts:AssumeRoleWithWebIdentity'),
        attach: [prod.awsManaged('AdministratorAccess', admin)],
      });
      return { intent: { authorizedAdmins: [role] } };
    }),

  pair('encrypted-data', 'Read access without the key',
    's3:GetObject on an encrypted bucket returns an error unless the caller may also use the key. Reporting it as access would be wrong.',
    'The key policy names only the application role.',
    { rule: 'ESC-02', subject: 'support', path: ['hijack-instance-session', 'read-data'] },
    ({ prod }, safe) => {
      const host = prod.role('batch-host', { trust: service('ec2'), inline: { read: policy(allow('Read', 's3:GetObject', 'arn:aws:s3:::scenario-patients/*'), allow('Key', 'kms:Decrypt')) } });
      const app = prod.role('patient-app', { trust: service('ecs-tasks'), inline: { read: policy(allow('Read', 's3:GetObject', 'arn:aws:s3:::scenario-patients/*')) } });
      const key = prod.resource(prod.at('kms', 'key/33333333-cccc-4ddd-8eee-000000000003'), {
        type: 'kms:key', name: 'patients key',
        policy: policy({ Sid: 'Use', Effect: 'Allow', Principal: { AWS: safe ? app : [app, host] }, Action: 'kms:Decrypt', Resource: '*' }),
      });
      prod.bucket('scenario-patients', { sensitivity: 'restricted', kmsKey: key });
      prod.resource(prod.at('ec2', 'instance/i-0f00000000000001'), { type: 'ec2:instance', name: 'batch host', role: host });
      prod.role('support', { trust: trusts({ Federated: `arn:aws:iam::${PROD}:saml-provider/sso` }, undefined, 'sts:AssumeRoleWithSAML'), inline: { shell: policy(allow('Shell', 'ssm:StartSession')) } });
    }, undefined),

  pair('two-people-one-path', 'An escalation that no single identity has',
    'The tester cannot change permissions, and the build role cannot assume anything. A tool that looks at identities one by one finds nothing.',
    'The build role may no longer edit the role that testers assume.',
    { rule: 'ESC-01', subject: 'tess', path: ['hijack-build', 'put-role-policy', 'assume-role'] },
    ({ dev }, safe) => {
      const fixtures = dev.role('qa-fixtures', { trust: trusts({ AWS: `arn:aws:iam::${DEV}:root` }), inline: { data: policy(allow('Data', 'dynamodb:PutItem', dev.at('dynamodb', 'table/qa'))) } });
      const other = dev.role('qa-reports', { trust: service('lambda') });
      const build = dev.role('qa-build', { trust: service('codebuild'), inline: { setup: policy(allow('Setup', 'iam:PutRolePolicy', safe ? other : fixtures)) } });
      dev.resource(dev.at('codebuild', 'project/regression'), { type: 'codebuild:project', role: build });
      dev.user('tess', { password: true, mfa: true, inline: { test: policy(allow('Run', 'codebuild:StartBuild', dev.at('codebuild', 'project/regression')), allow('Fixtures', 'sts:AssumeRole', fixtures)) } });
    }),

  pair('stored-access-key', 'A production key in a development secret',
    'The two accounts have no trust between them. The connection is an access key that someone saved for convenience.',
    'The key has been deleted, although the secret is still there.',
    { rule: 'ESC-01', subject: 'devon', path: ['stored-credentials'] },
    ({ dev, prod }, safe) => {
      const robot = prod.user('deploy-robot', { attach: [prod.awsManaged('AdministratorAccess', admin)], keys: safe ? [] : [{ age: 700, used: 3 }] });
      dev.resource(dev.at('secretsmanager', 'secret:old/deploy-key-Zz99Yy'), { name: 'old/deploy-key', credentialsFor: [robot] });
      dev.user('devon', { password: true, mfa: true, inline: { secrets: policy(allow('Secrets', 'secretsmanager:GetSecretValue', dev.at('secretsmanager', 'secret:old/*'))) } });
      return { intent: { authorizedAdmins: [robot] } };
    }),

  pair('confused-deputy', 'A vendor without an external ID',
    'The vendor is trusted. The question is whether another customer of the vendor can point it at your role.',
    'The trust policy requires sts:ExternalId.',
    { rule: 'EXP-02', subject: 'vendor-scanner' },
    ({ prod }, safe) => {
      prod.role('vendor-scanner', { trust: trusts({ AWS: 'arn:aws:iam::777777777777:root' }, safe ? { StringEquals: { 'sts:ExternalId': 'b7f1c2' } } : undefined), inline: { scan: policy(allow('Scan', 'ec2:Describe*')) } });
      return { intent: { trustedAccounts: ['777777777777'] } };
    }),

  pair('dormant-version', 'An old policy version that was never deleted',
    'The policy in force is harmless. Version 1, which allowed everything, is one API call away.',
    'The old version has been deleted.',
    { rule: 'ESC-01', subject: 'scheduler', path: ['set-default-policy-version'] },
    ({ prod }, safe) => {
      const tools = prod.managed('scheduler-tools', policy(allow('Run', 'states:StartExecution'), allow('Rollback', 'iam:SetDefaultPolicyVersion', prod.arn('policy', 'scheduler-*'))), safe ? [] : [admin]);
      prod.role('scheduler', { trust: service('ec2'), attach: [tools] });
    }),

  pair('mfa-condition', 'Administrator access behind MFA',
    'A stolen access key carries no MFA. If the user also has no device to enroll, the condition can never be met.',
    'The trust policy requires MFA.',
    { rule: 'ESC-01', subject: 'reporting', path: ['assume-role'] },
    ({ prod }, safe) => {
      const role = adminRole(prod, 'emergency', trusts({ AWS: `arn:aws:iam::${PROD}:root` }, safe ? { Bool: { 'aws:MultiFactorAuthPresent': 'true' } } : undefined));
      prod.user('reporting', { keys: [{ age: 30, used: 1 }], inline: { roles: policy(allow('Roles', 'sts:AssumeRole', prod.arn('role', '*'))) } });
      return { intent: { authorizedAdmins: [role] } };
    }, 'Resource policy'),

  pair('trust-chain', 'Three reasonable hops from development to production',
    'Each role names exactly who may assume it. Nobody decided that development should reach production.',
    'The production role no longer trusts the shared pipeline role.',
    { rule: 'ESC-03', subject: 'release-manager', path: ['assume-role', 'assume-role'] },
    ({ dev, shared, prod }, safe) => {
      const manager = dev.arn('role', 'release-manager');
      const pipeline = shared.arn('role', 'release-pipeline');
      const release = prod.arn('role', 'release-admin');
      const saml = trusts({ Federated: `arn:aws:iam::${DEV}:saml-provider/sso` }, undefined, 'sts:AssumeRoleWithSAML');
      dev.role('release-manager', { trust: saml, inline: { start: policy(allow('Start', 'sts:AssumeRole', pipeline)) } });
      shared.role('release-pipeline', { trust: trusts({ AWS: manager }), inline: { deploy: policy(allow('Deploy', 'sts:AssumeRole', release)) } });
      adminRole(prod, 'release-admin', trusts({ AWS: safe ? prod.arn('role', 'prod-pipeline') : pipeline }));
      prod.role('prod-pipeline', { trust: service('codebuild') });
      return { intent: { authorizedAdmins: [release] } };
    }),

  pair('public-bucket', '"Principal": "*" that is not public',
    'A wildcard principal is public only if nothing else narrows it down.',
    'A condition limits access to the organization.',
    { rule: 'EXP-01', subject: 'scenario-exports' },
    ({ prod }, safe) => {
      prod.bucket('scenario-exports', {
        sensitivity: 'confidential', blockPublicAccess: false,
        policy: policy({ Sid: 'Read', Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: 'arn:aws:s3:::scenario-exports/*', ...(safe ? { Condition: { StringEquals: { 'aws:PrincipalOrgID': 'o-scenario' } } } : {}) }),
      });
      prod.role('exporter', { trust: service('lambda') });
      return { organization: organization(PROD, []) };
    }, 'Resource policy'),

  pair('self-service-keys', 'Managing one’s own access keys',
    'Self-service policies are common and fine, as long as the resource is the caller. A wildcard in the same place takes over every user.',
    'The resource uses ${aws:username} instead of a wildcard.',
    { rule: 'ESC-01', subject: 'sam', path: ['create-access-key'] },
    ({ prod }, safe) => {
      const boss = prod.user('ops-admin', { password: true, mfa: true, attach: [prod.awsManaged('AdministratorAccess', admin)] });
      prod.user('sam', { password: true, mfa: true, inline: { keys: policy(allow('Keys', ['iam:CreateAccessKey', 'iam:ListAccessKeys'], prod.arn('user', safe ? '${aws:username}' : '*'))) } });
      return { intent: { authorizedAdmins: [boss] } };
    }),

  pair('delegated-role-creation', 'Letting a team create its own roles',
    'Creating roles and attaching policies is an administrator’s power, unless every new role has to carry a boundary.',
    'A condition makes the boundary mandatory.',
    { rule: 'ESC-01', subject: 'platform-team', path: ['create-principal', 'attach-role-policy'] },
    ({ prod }, safe) => {
      const boundary = prod.managed('service-boundary', policy(allow('Services', ['s3:GetObject', 'sqs:*', 'logs:*'])));
      prod.role('platform-team', {
        trust: service('ec2'),
        inline: { roles: policy(allow('Create', ['iam:CreateRole', 'iam:AttachRolePolicy'], prod.arn('role', 'svc-*'), safe ? { StringEquals: { 'iam:PermissionsBoundary': boundary } } : undefined)) },
      });
    }, 'Permissions boundary'),

  pair('detection-off', 'Who can switch off the alarm',
    'Stopping both the audit log and threat detection is worth a guardrail of its own.',
    'An SCP protects logging for the whole organization.',
    { rule: 'CMB-02', subject: 'observability' },
    ({ prod }, safe) => {
      prod.role('observability', { trust: service('lambda'), inline: { manage: policy(allow('Manage', ['cloudtrail:*', 'guardduty:*'])) } });
      return { organization: organization(PROD, safe ? [{ id: 'p-detect', name: 'protect-detection', type: 'SERVICE_CONTROL_POLICY', document: policy(deny('Protect', ['cloudtrail:StopLogging', 'cloudtrail:DeleteTrail', 'cloudtrail:PutEventSelectors'])) }] : []) };
    }, 'Service control policy'),

  pair('bucket-policy-rewrite', 'Granting oneself access through the bucket',
    'No permission to read the data, but permission to decide who may.',
    'The role can no longer change bucket policies.',
    { rule: 'ESC-02', subject: 'website-deployer', path: ['rewrite-resource-policy'] },
    ({ prod }, safe) => {
      prod.bucket('scenario-payroll', { sensitivity: 'restricted' });
      prod.role('website-deployer', { trust: service('codebuild'), inline: { deploy: policy(allow('Deploy', safe ? ['s3:PutObject'] : ['s3:PutObject', 's3:PutBucketPolicy'], ['arn:aws:s3:::scenario-*', 'arn:aws:s3:::scenario-*/website/*'])) } });
    }),
];
