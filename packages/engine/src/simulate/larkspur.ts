import type { Bundle } from '../model/bundle.ts';
import { AccountBuilder, allow, deny, policy, service, trusts, type Conditions } from './builder.ts';

/**
 * Larkspur Pay: a fictional payments company with six AWS accounts.
 *
 * The environment mixes three kinds of configuration, all modeled on patterns that occur in practice:
 *   - weaknesses that CloudGraph should find;
 *   - look-alikes that are contained by a boundary, an SCP, a condition or a key policy and should not be
 *     reported (marked "Contained" below);
 *   - ordinary, reasonable access.
 * No account, person, key or bucket in it exists.
 */
export const LARKSPUR_AS_OF = '2026-12-01T09:00:00Z';

const VENDOR = '777777777777';
const UNKNOWN = '888888888888';
const ORG = 'o-larkspurpay';

const admin = policy(allow('AllowAll', '*'));
delete (admin.Statement as { Sid?: string }[])[0]?.Sid;

const powerUser = policy(
  { Effect: 'Allow', NotAction: ['iam:*', 'organizations:*', 'account:*'], Resource: '*' },
  {
    Effect: 'Allow',
    Action: ['account:GetAccountInformation', 'account:GetPrimaryEmail', 'account:ListRegions', 'iam:CreateServiceLinkedRole', 'iam:DeleteServiceLinkedRole', 'iam:ListRoles', 'organizations:DescribeEffectivePolicy', 'organizations:DescribeOrganization'],
    Resource: '*',
  },
);

const readOnly = policy(
  allow('Describe', ['ec2:Describe*', 'rds:Describe*', 'ecs:Describe*', 'ecs:List*', 'lambda:List*', 'lambda:GetFunctionConfiguration', 'cloudwatch:Get*', 'cloudwatch:List*', 'cloudwatch:Describe*', 'logs:Describe*', 's3:ListAllMyBuckets', 's3:GetBucket*', 'iam:Get*', 'iam:List*', 'kms:Describe*', 'kms:List*', 'cloudtrail:Describe*', 'cloudtrail:Get*', 'guardduty:Get*', 'guardduty:List*', 'config:Describe*', 'config:Get*']),
);

const mfa: Conditions = { Bool: { 'aws:MultiFactorAuthPresent': 'true' } };
const saml = (account: string) => trusts({ Federated: `arn:aws:iam::${account}:saml-provider/AWSSSO_larkspur_DO_NOT_DELETE` }, { StringEquals: { 'SAML:aud': 'https://signin.aws.amazon.com/saml' } }, 'sts:AssumeRoleWithSAML');

export function larkspurPay(): Bundle {
  const account = (id: string, name: string, environment: ConstructorParameters<typeof AccountBuilder>[2]): AccountBuilder => new AccountBuilder(id, name, environment, LARKSPUR_AS_OF);
  const management = account('111111111111', 'management', 'management');
  const security = account('222222222222', 'security', 'security');
  const shared = account('333333333333', 'shared-services', 'shared');
  const production = account('444444444444', 'payments-prod', 'production');
  const data = account('555555555555', 'data-platform', 'production');
  const development = account('666666666666', 'payments-dev', 'development');
  const all = [management, security, shared, production, data, development];

  // ---------------------------------------------------------------- present in every account
  const authorizedAdmins: string[] = [];
  const ssoPath = '/aws-reserved/sso.amazonaws.com/';
  const sso = (a: AccountBuilder, set: string, attach: string[], inline?: Record<string, ReturnType<typeof policy>>): string =>
    a.role(`AWSReservedSSO_${set}_${a.id.slice(0, 4)}c1d2e3f4a5b6`, { path: ssoPath, trust: saml(a.id), attach, ...(inline ? { inline } : {}) });
  const administratorAccess = new Map(all.map((a) => [a, a.awsManaged('AdministratorAccess', admin)]));
  const audit = new Map(all.map((a) => [a, a.managed('read-only-audit', readOnly)]));

  for (const a of all) {
    authorizedAdmins.push(sso(a, 'PlatformAdministrator', [administratorAccess.get(a) as string]));
    a.role('SecurityAuditReadOnly', { trust: trusts({ AWS: security.arn('role', 'security-analyst') }), attach: [audit.get(a) as string], lastUsed: 2 });
    a.role('AWSServiceRoleForOrganizations', { path: '/aws-service-role/organizations.amazonaws.com/', trust: service('organizations'), lastUsed: 30 });
  }

  // ---------------------------------------------------------------- management
  authorizedAdmins.push(
    management.user('break-glass', { attach: [administratorAccess.get(management) as string], password: true, mfa: true, tags: { purpose: 'emergency access' } }),
  );
  const billing = management.bucket('larkspur-billing-reports', { sensitivity: 'internal' });
  management.user('finance-export', {
    keys: [{ age: 61, used: 0 }],
    inline: { 'read-billing-reports': policy(allow('ReadReports', ['s3:GetObject', 's3:ListBucket'], [billing, `${billing}/*`]), allow('Costs', ['ce:Get*'])) },
  });

  // ---------------------------------------------------------------- security
  const logs = security.bucket('larkspur-log-archive', {
    sensitivity: 'internal',
    policy: policy({
      Sid: 'OrganizationTrail', Effect: 'Allow', Principal: { Service: 'cloudtrail.amazonaws.com' }, Action: 's3:PutObject', Resource: 'arn:aws:s3:::larkspur-log-archive/*',
      Condition: { StringEquals: { 'aws:SourceOrgID': ORG } },
    }),
  });
  security.role('security-analyst', {
    trust: saml(security.id),
    attach: [audit.get(security) as string],
    inline: {
      'audit-every-account': policy(allow('AssumeAudit', 'sts:AssumeRole', 'arn:aws:iam::*:role/SecurityAuditReadOnly')),
      'read-logs': policy(allow('ReadLogs', ['s3:GetObject', 's3:ListBucket'], [logs, `${logs}/*`])),
    },
  });
  const responder = security.role('incident-responder', {
    trust: saml(security.id),
    inline: { 'enter-accounts': policy(allow('AssumeResponse', 'sts:AssumeRole', 'arn:aws:iam::*:role/IncidentResponse', mfa)) },
  });
  authorizedAdmins.push(responder);
  for (const a of [production, data]) {
    authorizedAdmins.push(a.role('IncidentResponse', { trust: trusts({ AWS: responder }, mfa), attach: [administratorAccess.get(a) as string], lastUsed: 47 }));
  }
  security.user('siem-forwarder', {
    keys: [{ age: 412, used: 0 }],
    inline: { 'read-log-archive': policy(allow('ReadLogs', ['s3:GetObject', 's3:ListBucket'], [logs, `${logs}/*`])) },
  });
  security.role('guardduty-notifier', { trust: service('lambda'), inline: { notify: policy(allow('Notify', 'sns:Publish', security.at('sns', 'security-alerts'))) } });
  security.resource(security.at('lambda', 'function:guardduty-notifier'), { role: security.arn('role', 'guardduty-notifier') });
  security.resource(security.at('sns', 'security-alerts'), { type: 'sns:topic', name: 'security-alerts' });

  // ---------------------------------------------------------------- shared services: build and deployment
  const github = `arn:aws:iam::${shared.id}:oidc-provider/token.actions.githubusercontent.com`;
  const deployRole = production.arn('role', 'deploy/payments-deploy');
  const stagingDeploy = development.arn('role', 'deploy/payments-deploy');
  const registry = shared.resource(shared.at('ecr', 'repository/payments-api'), { type: 'ecr:repository', name: 'payments-api images' });
  const pushImages = policy(allow('Login', 'ecr:GetAuthorizationToken'), allow('Push', ['ecr:BatchCheckLayerAvailability', 'ecr:PutImage', 'ecr:InitiateLayerUpload', 'ecr:UploadLayerPart', 'ecr:CompleteLayerUpload'], registry));

  // Weakness: "repo:larkspurpay*" also matches organizations that anyone can register, such as "larkspurpay-x".
  const ciDeploy = shared.role('github-actions-deploy', {
    trust: trusts({ Federated: github }, { StringEquals: { 'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com' }, StringLike: { 'token.actions.githubusercontent.com:sub': 'repo:larkspurpay*' } }, 'sts:AssumeRoleWithWebIdentity'),
    inline: { 'push-images': pushImages, 'assume-deploy-roles': policy(allow('Deploy', 'sts:AssumeRole', [deployRole, stagingDeploy])) },
    lastUsed: 0,
    used: { 'sts:AssumeRole': { on: [deployRole, stagingDeploy] }, 'ecr:GetAuthorizationToken': 0, 'ecr:PutImage': 0, 'ecr:InitiateLayerUpload': 0, 'ecr:UploadLayerPart': 0, 'ecr:CompleteLayerUpload': 0, 'ecr:BatchCheckLayerAvailability': 0 },
  });
  // Contained: the same setup with the repository and branch pinned.
  const docsSite = shared.bucket('larkspur-developer-docs', {
    sensitivity: 'public', blockPublicAccess: false,
    policy: policy({ Sid: 'Website', Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: 'arn:aws:s3:::larkspur-developer-docs/*' }),
  });
  shared.role('github-actions-docs', {
    trust: trusts({ Federated: github }, { StringEquals: { 'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com', 'token.actions.githubusercontent.com:sub': 'repo:larkspurpay/docs:ref:refs/heads/main' } }, 'sts:AssumeRoleWithWebIdentity'),
    inline: { 'publish-docs': policy(allow('Publish', ['s3:PutObject', 's3:DeleteObject'], `${docsSite}/*`)) },
    used: { 's3:PutObject': 3, 's3:DeleteObject': 3 },
  });
  // Weakness: a long-term key from before the move to GitHub Actions, with a copy in a development secret.
  const legacyCi = shared.user('ci-legacy', {
    keys: [{ age: 803, used: 12 }],
    inline: { 'push-images': pushImages, 'assume-deploy-role': policy(allow('Deploy', 'sts:AssumeRole', deployRole)) },
  });
  shared.role('image-scanner', { trust: service('lambda'), inline: { scan: policy(allow('Read', ['ecr:DescribeImages', 'ecr:BatchGetImage', 'ecr:GetDownloadUrlForLayer'], registry)) } });
  shared.resource(shared.at('lambda', 'function:image-scanner'), { role: shared.arn('role', 'image-scanner') });

  // ---------------------------------------------------------------- production: payments
  const paymentsKey = production.at('kms', 'key/11111111-aaaa-4bbb-8ccc-000000000001');
  const apiRole = production.arn('role', 'payments-api-task');
  const ledgerRole = production.arn('role', 'ledger-batch-task');
  const execRole = production.arn('role', 'payments-cfn-exec');
  const bastionRole = production.arn('role', 'ops-bastion');
  production.resource(paymentsKey, {
    type: 'kms:key', name: 'payments-data key', sensitivity: 'restricted',
    policy: policy(
      { Sid: 'Administration', Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${production.id}:root` }, Action: ['kms:Create*', 'kms:Describe*', 'kms:Enable*', 'kms:List*', 'kms:Put*', 'kms:Update*', 'kms:Revoke*', 'kms:Get*', 'kms:TagResource', 'kms:ScheduleKeyDeletion'], Resource: '*' },
      { Sid: 'Workloads', Effect: 'Allow', Principal: { AWS: [apiRole, ledgerRole, bastionRole] }, Action: ['kms:Decrypt', 'kms:GenerateDataKey'], Resource: '*' },
    ),
  });
  const cardTable = production.resource(production.at('dynamodb', 'table/card-tokens'), { name: 'card-tokens', sensitivity: 'restricted', kmsKey: paymentsKey });
  const ledgerTable = production.resource(production.at('dynamodb', 'table/ledger'), { name: 'ledger', sensitivity: 'confidential', kmsKey: paymentsKey });
  const statements = production.bucket('larkspur-merchant-statements', { sensitivity: 'confidential', kmsKey: paymentsKey });
  const cardExports = production.bucket('larkspur-cardholder-exports', { sensitivity: 'restricted', kmsKey: paymentsKey });
  const receipts = production.bucket('larkspur-receipts', { sensitivity: 'confidential' });
  // Weakness: a bucket for support attachments that somebody opened to the internet.
  const uploads = production.bucket('larkspur-support-uploads', {
    sensitivity: 'confidential', blockPublicAccess: false,
    policy: policy({ Sid: 'TemporaryDownload', Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: 'arn:aws:s3:::larkspur-support-uploads/*' }),
  });
  // Contained: "Principal": "*", but only for members of the organization.
  production.bucket('larkspur-partner-feeds', {
    sensitivity: 'confidential', blockPublicAccess: false,
    policy: policy({ Sid: 'WithinOrganization', Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: 'arn:aws:s3:::larkspur-partner-feeds/*', Condition: { StringEquals: { 'aws:PrincipalOrgID': ORG } } }),
  });
  const processorSecret = production.resource(production.at('secretsmanager', 'secret:payments/card-processor-api-key-Ab12Cd'), { name: 'payments/card-processor-api-key', sensitivity: 'restricted', kmsKey: paymentsKey });
  const databaseSecret = production.resource(production.at('secretsmanager', 'secret:payments/ledger-db-credentials-Ef34Gh'), { name: 'payments/ledger-db-credentials', sensitivity: 'restricted' });
  production.resource(production.at('rds', 'cluster:payments-ledger'), { type: 'rds:cluster', name: 'payments-ledger', sensitivity: 'restricted' });
  // Weakness: settlement messages shared with an account nobody recognizes.
  production.resource(production.at('sqs', 'settlement-events'), {
    type: 'sqs:queue', name: 'settlement-events', sensitivity: 'confidential',
    policy: policy({ Sid: 'PartnerConsumer', Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${UNKNOWN}:root` }, Action: ['sqs:ReceiveMessage', 'sqs:DeleteMessage', 'sqs:GetQueueAttributes'], Resource: production.at('sqs', 'settlement-events') }),
  });

  production.role('payments-api-task', {
    trust: service('ecs-tasks'),
    inline: {
      'payments-api': policy(
        allow('Tokens', ['dynamodb:GetItem', 'dynamodb:PutItem', 'dynamodb:Query', 'dynamodb:UpdateItem'], cardTable),
        allow('ProcessorKey', 'secretsmanager:GetSecretValue', processorSecret),
        allow('Receipts', 's3:PutObject', `${receipts}/*`),
        allow('Settlement', 'sqs:SendMessage', production.at('sqs', 'settlement-events')),
      ),
    },
    lastUsed: 0,
    used: { 'dynamodb:GetItem': { on: [cardTable] }, 'dynamodb:PutItem': { on: [cardTable] }, 'dynamodb:Query': { on: [cardTable] }, 'secretsmanager:GetSecretValue': { on: [processorSecret] }, 's3:PutObject': 0, 'sqs:SendMessage': 0 },
  });
  production.resource(production.at('ecs', 'task/payments/payments-api'), { type: 'ecs:task', name: 'payments-api', role: apiRole, internetFacing: true });
  production.role('ledger-batch-task', {
    trust: service('ecs-tasks'),
    inline: {
      'ledger-batch': policy(
        allow('Ledger', ['dynamodb:Query', 'dynamodb:BatchWriteItem', 'dynamodb:Scan'], ledgerTable),
        allow('Statements', ['s3:PutObject', 's3:GetObject'], `${statements}/*`),
        allow('Database', 'secretsmanager:GetSecretValue', databaseSecret),
      ),
    },
    lastUsed: 0,
    used: { 'dynamodb:Query': { on: [ledgerTable] }, 'dynamodb:BatchWriteItem': { on: [ledgerTable] }, 's3:PutObject': 0, 'secretsmanager:GetSecretValue': { on: [databaseSecret] } },
  });
  production.resource(production.at('ecs', 'task/payments/ledger-batch'), { type: 'ecs:task', name: 'ledger-batch', role: ledgerRole });

  // Weakness: an internet-facing function whose role has all of S3.
  production.role('receipt-webhook', {
    trust: service('lambda'),
    inline: { 'receipt-storage': policy(allow('Storage', 's3:*'), allow('Logs', ['logs:CreateLogStream', 'logs:PutLogEvents'], production.at('logs', 'log-group:/aws/lambda/receipt-webhook:*'))) },
    lastUsed: 0,
    used: { 's3:PutObject': { on: [receipts] }, 's3:GetObject': { on: [receipts] }, 'logs:CreateLogStream': 0, 'logs:PutLogEvents': 0 },
  });
  production.resource(production.at('lambda', 'function:receipt-webhook'), { role: production.arn('role', 'receipt-webhook'), internetFacing: true });

  // Weakness: deployments run CloudFormation with an administrator role, so whoever deploys is an administrator.
  production.role('payments-cfn-exec', {
    trust: service('cloudformation'),
    attach: [administratorAccess.get(production) as string],
    lastUsed: 0,
    used: Object.fromEntries(
      ['ecs:UpdateService', 'ecs:DescribeServices', 'lambda:UpdateFunctionConfiguration', 'lambda:GetFunctionConfiguration', 'dynamodb:DescribeTable', 'dynamodb:UpdateTable', 's3:PutBucketTagging', 's3:PutLifecycleConfiguration', 'logs:CreateLogGroup', 'logs:PutRetentionPolicy', 'sqs:GetQueueAttributes', 'sqs:TagQueue', 'elasticloadbalancing:ModifyListener', 'elasticloadbalancing:DescribeListeners'].map((a) => [a, 2]),
    ),
  });
  production.role('payments-deploy', {
    path: '/deploy/',
    trust: trusts({ AWS: [ciDeploy, legacyCi] }),
    inline: {
      deploy: policy(
        allow('Stacks', ['cloudformation:CreateStack', 'cloudformation:UpdateStack', 'cloudformation:DescribeStacks', 'cloudformation:DescribeStackEvents'], production.at('cloudformation', 'stack/payments-*')),
        allow('ExecutionRole', 'iam:PassRole', execRole),
      ),
    },
    lastUsed: 0,
    used: { 'cloudformation:UpdateStack': { on: [production.at('cloudformation', 'stack/payments-api/1')] }, 'cloudformation:DescribeStacks': 0, 'cloudformation:DescribeStackEvents': 0, 'iam:PassRole': { on: [execRole] } },
  });
  production.resource(production.at('cloudformation', 'stack/payments-api/1'), { type: 'cloudformation:stack', name: 'payments-api stack', role: execRole });

  // Weakness: support staff may open a shell on any instance, including the one that can read card data.
  production.role('ops-bastion', {
    trust: service('ec2'),
    inline: {
      'bastion-tools': policy(
        allow('Agent', ['ssmmessages:CreateControlChannel', 'ssmmessages:CreateDataChannel', 'ssmmessages:OpenControlChannel', 'ssmmessages:OpenDataChannel', 'ssm:UpdateInstanceInformation']),
        allow('Tables', ['dynamodb:Query', 'dynamodb:Scan', 'dynamodb:GetItem'], production.at('dynamodb', 'table/*')),
        allow('Exports', ['s3:GetObject', 's3:ListBucket'], [cardExports, `${cardExports}/*`]),
        allow('DatabaseLogin', 'secretsmanager:GetSecretValue', production.at('secretsmanager', 'secret:payments/*')),
      ),
    },
    used: { 'ssm:UpdateInstanceInformation': 0, 'ssmmessages:OpenDataChannel': 1, 'secretsmanager:GetSecretValue': { daysAgo: 9, on: [databaseSecret] } },
  });
  production.resource(production.at('ec2', 'instance/i-0a1b2c3d4e5f60001'), { type: 'ec2:instance', name: 'ops-bastion host', role: bastionRole, tags: { Name: 'ops-bastion' } });
  sso(production, 'SupportEngineer', [audit.get(production) as string], {
    'support-tools': policy(
      allow('Shell', ['ssm:StartSession', 'ssm:TerminateSession', 'ssm:ResumeSession'], [production.at('ec2', 'instance/*'), production.at('ssm', 'session/${aws:username}-*')]),
      allow('Uploads', ['s3:GetObject', 's3:ListBucket'], [uploads, `${uploads}/*`]),
    ),
  });
  sso(production, 'ReadOnly', [audit.get(production) as string]);

  // Weakness: one maintenance role can remove both the data and the backups, and copy snapshots out.
  production.role('db-maintenance', {
    trust: service('lambda'),
    inline: {
      'snapshot-rotation': policy(
        allow('Snapshots', ['rds:CreateDBClusterSnapshot', 'rds:DeleteDBClusterSnapshot', 'rds:ModifyDBClusterSnapshotAttribute', 'rds:DescribeDBClusterSnapshots']),
        allow('Clusters', ['rds:DeleteDBCluster', 'rds:ModifyDBCluster', 'rds:DescribeDBClusters']),
      ),
    },
    used: { 'rds:CreateDBClusterSnapshot': 1, 'rds:DeleteDBClusterSnapshot': 1, 'rds:DescribeDBClusterSnapshots': 1, 'rds:DescribeDBClusters': 1 },
  });
  production.resource(production.at('lambda', 'function:snapshot-rotation'), { role: production.arn('role', 'db-maintenance') });

  // Weakness: a known vendor, without an external ID.
  production.role('vendor-monitoring', {
    trust: trusts({ AWS: `arn:aws:iam::${VENDOR}:root` }),
    attach: [audit.get(production) as string],
    inline: { 'collect-artifacts': policy(allow('Artifacts', 's3:GetObject')) },
    lastUsed: 0,
    used: { 'cloudwatch:GetMetricData': 0, 'ec2:DescribeInstances': 0, 'ecs:DescribeServices': 0, 'rds:DescribeDBClusters': 0 },
  });
  // Contained: the same vendor, set up correctly.
  production.role('vendor-cost-reports', {
    trust: trusts({ AWS: `arn:aws:iam::${VENDOR}:root` }, { StringEquals: { 'sts:ExternalId': 'larkspur-7f3c9e' } }),
    inline: { costs: policy(allow('Costs', ['ce:GetCostAndUsage', 'ce:GetCostForecast'])) },
    lastUsed: 1,
  });
  // Weakness: left over from a migration. Dormant, trusted by an unknown account, and close to administrator.
  production.role('datacenter-migration', {
    trust: trusts({ AWS: `arn:aws:iam::${UNKNOWN}:root` }),
    attach: [production.awsManaged('PowerUserAccess', powerUser)],
    inline: { 'pass-roles': policy(allow('PassAnyRole', 'iam:PassRole')) },
    lastUsed: 418,
  });

  // Contained: delegated role creation that is only possible with a boundary attached.
  const workloadBoundary = production.managed(
    'workload-boundary',
    policy(allow('WorkloadServices', ['s3:GetObject', 's3:PutObject', 'dynamodb:*Item', 'dynamodb:Query', 'sqs:*Message', 'logs:*', 'secretsmanager:GetSecretValue'], '*', { StringEquals: { 'aws:ResourceTag/team': '${aws:PrincipalTag/team}' } })),
  );
  production.role('service-role-factory', {
    trust: service('lambda'),
    inline: {
      'create-bounded-roles': policy(
        allow('CreateBounded', ['iam:CreateRole', 'iam:PutRolePolicy', 'iam:AttachRolePolicy'], production.arn('role', 'svc-*'), { StringEquals: { 'iam:PermissionsBoundary': workloadBoundary } }),
        allow('Trust', ['iam:UpdateAssumeRolePolicy', 'iam:TagRole'], production.arn('role', 'svc-*')),
      ),
    },
    used: { 'iam:CreateRole': 11, 'iam:PutRolePolicy': 11, 'iam:TagRole': 11 },
  });
  production.resource(production.at('lambda', 'function:service-role-factory'), { role: production.arn('role', 'service-role-factory') });
  for (const name of ['notifications', 'fx-rates', 'refunds']) {
    production.role(`svc-${name}`, { trust: service('ecs-tasks'), boundary: workloadBoundary, tags: { team: name }, inline: { access: policy(allow('Queue', ['sqs:ReceiveMessage', 'sqs:DeleteMessage'], production.at('sqs', `${name}-*`)), allow('Logs', 'logs:PutLogEvents')) } });
    production.resource(production.at('ecs', `task/payments/${name}`), { type: 'ecs:task', name, role: production.arn('role', `svc-${name}`), tags: { team: name } });
  }
  // Contained: may read the encrypted exports, but the key policy does not let it decrypt them.
  production.role('reconciliation-report', {
    trust: service('lambda'),
    inline: { 'read-exports': policy(allow('Exports', ['s3:GetObject', 's3:ListBucket'], [cardExports, `${cardExports}/*`, `${statements}/*`]), allow('Keys', 'kms:Decrypt', production.at('kms', 'key/*'))) },
  });
  production.resource(production.at('lambda', 'function:reconciliation-report'), { role: production.arn('role', 'reconciliation-report') });
  // Contained: may stop audit logging according to its own policy. An SCP forbids it.
  production.role('platform-automation', {
    trust: service('lambda'),
    inline: { 'manage-observability': policy(allow('Observability', ['cloudtrail:*', 'guardduty:*', 'cloudwatch:*', 'logs:*', 'config:*'])) },
  });
  production.resource(production.at('lambda', 'function:platform-automation'), { role: production.arn('role', 'platform-automation') });

  // ---------------------------------------------------------------- data platform
  const customerKey = data.at('kms', 'key/22222222-bbbb-4ccc-8ddd-000000000002');
  const glueRole = data.arn('role', 'service-role/glue-etl');
  data.resource(customerKey, {
    type: 'kms:key', name: 'customer-data key', sensitivity: 'restricted',
    policy: policy(
      { Sid: 'EnableIAMPolicies', Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${data.id}:root` }, Action: 'kms:*', Resource: '*' },
    ),
  });
  const customer360 = data.bucket('larkspur-customer-360', { sensitivity: 'restricted', kmsKey: customerKey });
  const curated = data.bucket('larkspur-analytics-curated', { sensitivity: 'internal' });
  const raw = data.bucket('larkspur-analytics-raw', { sensitivity: 'confidential', kmsKey: customerKey });
  // Contained: the bucket policy says "*", a resource control policy says no.
  data.bucket('larkspur-research-exchange', {
    sensitivity: 'confidential', blockPublicAccess: false,
    policy: policy({ Sid: 'Exchange', Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: 'arn:aws:s3:::larkspur-research-exchange/*' }),
  });
  data.role('glue-etl', {
    path: '/service-role/', trust: service('glue'),
    inline: { etl: policy(allow('Lake', ['s3:GetObject', 's3:PutObject', 's3:ListBucket'], ['arn:aws:s3:::larkspur-*', 'arn:aws:s3:::larkspur-*/*']), allow('Keys', ['kms:Decrypt', 'kms:GenerateDataKey'], customerKey), allow('Logs', 'logs:PutLogEvents')) },
    lastUsed: 0,
    used: { 's3:GetObject': { on: [raw, customer360] }, 's3:PutObject': { on: [curated] }, 's3:ListBucket': 0, 'kms:Decrypt': { on: [customerKey] }, 'kms:GenerateDataKey': 0, 'logs:PutLogEvents': 0 },
  });
  data.role('sagemaker-execution', {
    path: '/service-role/', trust: service('sagemaker'),
    inline: { notebooks: policy(allow('Lake', ['s3:GetObject', 's3:PutObject', 's3:ListBucket'], ['arn:aws:s3:::larkspur-*', 'arn:aws:s3:::larkspur-*/*']), allow('Keys', 'kms:Decrypt', customerKey), allow('Models', ['sagemaker:CreateModel', 'sagemaker:CreateEndpoint'])) },
    used: { 's3:GetObject': { on: [curated] }, 's3:PutObject': { on: [curated] }, 's3:ListBucket': 2, 'sagemaker:CreateModel': 20 },
  });
  // Weakness: may hand any service role to a notebook, including one that can decrypt customer data.
  sso(data, 'DataScientist', [], {
    notebooks: policy(
      allow('Notebooks', ['sagemaker:CreateNotebookInstance', 'sagemaker:CreatePresignedNotebookInstanceUrl', 'sagemaker:StopNotebookInstance', 'sagemaker:ListNotebookInstances']),
      allow('PassServiceRoles', 'iam:PassRole', data.arn('role', 'service-role/*')),
      allow('Curated', ['s3:GetObject', 's3:ListBucket'], [curated, `${curated}/*`]),
    ),
  });
  sso(data, 'DataEngineer', [], {
    pipelines: policy(
      allow('Jobs', ['glue:CreateJob', 'glue:StartJobRun', 'glue:GetJob', 'glue:GetJobRun', 'glue:UpdateJob']),
      allow('PassGlue', 'iam:PassRole', glueRole, { StringEquals: { 'iam:PassedToService': 'glue.amazonaws.com' } }),
      allow('Curated', ['s3:GetObject', 's3:PutObject', 's3:ListBucket'], [curated, `${curated}/*`]),
    ),
  });
  // Weakness: version 1 of this policy allowed everything and was never deleted.
  const dataTools = data.managed(
    'data-pipeline-tools',
    policy(allow('Pipelines', ['glue:StartJobRun', 'glue:GetJobRun', 'glue:BatchStopJobRun', 'states:StartExecution']), allow('PolicyRollback', ['iam:SetDefaultPolicyVersion', 'iam:GetPolicyVersion', 'iam:ListPolicyVersions'], data.arn('policy', 'data-*'))),
    [policy(allow('Pipelines', ['glue:*', 'states:*'])), admin],
  );
  data.role('airflow-worker', { trust: service('ec2'), attach: [dataTools], used: { 'glue:StartJobRun': 0, 'glue:GetJobRun': 0, 'states:StartExecution': 6 } });
  data.resource(data.at('ec2', 'instance/i-0a1b2c3d4e5f60002'), { type: 'ec2:instance', name: 'airflow host', role: data.arn('role', 'airflow-worker') });
  data.user('bi-dashboard', {
    keys: [{ age: 266, used: 0 }],
    inline: { queries: policy(allow('Query', ['athena:StartQueryExecution', 'athena:GetQueryExecution', 'athena:GetQueryResults', 'glue:GetTable', 'glue:GetDatabase']), allow('Curated', ['s3:GetObject', 's3:ListBucket'], [curated, `${curated}/*`])) },
  });

  // ---------------------------------------------------------------- development
  const devAdmin = administratorAccess.get(development) as string;
  development.resource(development.at('secretsmanager', 'secret:legacy/ci-aws-keys-Kl56Mn'), { name: 'legacy/ci-aws-keys', sensitivity: 'confidential', credentialsFor: [legacyCi] });
  development.resource(development.at('secretsmanager', 'secret:dev/test-card-processor-Op78Qr'), { name: 'dev/test-card-processor', sensitivity: 'internal' });
  development.bucket('larkspur-dev-artifacts', { sensitivity: 'internal' });
  const selfService = development.managed(
    'self-service-credentials',
    // Contained: the policy variable limits these actions to the caller's own user.
    policy(allow('OwnKeys', ['iam:CreateAccessKey', 'iam:DeleteAccessKey', 'iam:ListAccessKeys', 'iam:UpdateLoginProfile', 'iam:ChangePassword', 'iam:EnableMFADevice', 'iam:ResyncMFADevice'], 'arn:aws:iam::*:user/${aws:username}')),
  );
  // Weakness: PassRole on every role, plus permission to create functions; and secrets without any limit.
  const developerAccess = development.managed(
    'developer-access',
    policy(
      allow('Build', ['lambda:CreateFunction', 'lambda:UpdateFunctionCode', 'lambda:InvokeFunction', 'lambda:GetFunction', 'lambda:DeleteFunction', 'apigateway:*', 'cloudwatch:Get*', 'logs:Get*', 'logs:FilterLogEvents']),
      allow('Storage', ['s3:GetObject', 's3:PutObject', 's3:ListBucket', 'dynamodb:*']),
      allow('Roles', 'iam:PassRole'),
      allow('Secrets', 'secretsmanager:GetSecretValue'),
    ),
  );
  development.group('developers', { attach: [developerAccess, selfService] });
  const automationRole = development.role('dev-account-automation', {
    trust: service('lambda'), attach: [devAdmin], lastUsed: 0,
    used: { 'ec2:DescribeInstances': 0, 'ec2:StopInstances': 0, 'rds:StopDBInstance': 0, 'rds:DescribeDBInstances': 0, 'lambda:ListFunctions': 0 },
  });
  development.resource(development.at('lambda', 'function:nightly-shutdown'), { role: automationRole });
  development.role('dev-lambda-basic', { trust: service('lambda'), inline: { logs: policy(allow('Logs', ['logs:CreateLogStream', 'logs:PutLogEvents'])) } });
  development.resource(development.at('lambda', 'function:payments-api-dev'), { role: development.arn('role', 'dev-lambda-basic'), internetFacing: true });

  const developer = (name: string, o: { mfa?: boolean; keys?: { age: number; used?: number }[]; groups?: string[] } = {}): string =>
    development.user(name, {
      groups: o.groups ?? ['developers'], password: true, mfa: o.mfa ?? true, keys: o.keys ?? [],
      used: { 'lambda:CreateFunction': 4, 'lambda:UpdateFunctionCode': 1, 'lambda:InvokeFunction': 1, 's3:PutObject': 2, 's3:GetObject': 1, 'dynamodb:Query': 3, 'iam:PassRole': { daysAgo: 4, on: [development.arn('role', 'dev-lambda-basic')] }, 'logs:FilterLogEvents': 1 },
    });
  developer('amara.osei', { keys: [{ age: 34, used: 1 }] });
  developer('ben.ito', { mfa: false, keys: [{ age: 211, used: 3 }] });
  developer('chloe.marsh');
  developer('diego.silva', { keys: [{ age: 58, used: 2 }] });

  // Contained: administrator access for the team lead, on purpose, and only with MFA.
  const powerAdmin = development.role('dev-power-admin', { trust: trusts({ AWS: `arn:aws:iam::${development.id}:root` }, mfa), attach: [devAdmin], lastUsed: 5 });
  authorizedAdmins.push(powerAdmin);
  development.group('team-leads', { inline: { elevate: policy(allow('Elevate', 'sts:AssumeRole', powerAdmin)) } });
  authorizedAdmins.push(developer('elif.kaya', { groups: ['developers', 'team-leads'] }));
  // Contained: may assume any role, but the only useful one needs MFA and this user has no device.
  development.user('load-test', { keys: [{ age: 75, used: 6 }], inline: { 'run-load-tests': policy(allow('AssumeAny', 'sts:AssumeRole', development.arn('role', '*')), allow('Invoke', 'lambda:InvokeFunction', development.at('lambda', 'function:payments-api-dev'))) } });

  // Weakness: contractors manage their own policies inside a boundary, and may also delete the boundary.
  const ownPolicies = policy(
    allow('OwnPolicies', ['iam:PutUserPolicy', 'iam:DeleteUserPolicy', 'iam:DeleteUserPermissionsBoundary'], 'arn:aws:iam::*:user/${aws:username}'),
    allow('Sandbox', ['s3:*Object', 's3:ListBucket'], ['arn:aws:s3:::larkspur-dev-artifacts', 'arn:aws:s3:::larkspur-dev-artifacts/*']),
  );
  const contractorBoundary = development.managed('contractor-boundary', policy(allow('Sandbox', ['s3:*', 'lambda:*', 'logs:*', 'iam:*UserPolicy', 'iam:*PermissionsBoundary'])));
  development.user('contractor.jules', { password: true, mfa: true, boundary: contractorBoundary, inline: { 'self-managed': ownPolicies } });
  // Contained: the same permissions, inside a boundary that protects itself.
  const internBoundary = development.managed(
    'intern-boundary',
    policy(allow('Sandbox', ['s3:*', 'lambda:Get*', 'lambda:List*', 'logs:*', 'iam:*UserPolicy']), deny('KeepBoundary', ['iam:DeleteUserPermissionsBoundary', 'iam:PutUserPermissionsBoundary'])),
  );
  development.user('intern.noor', { password: true, mfa: true, boundary: internBoundary, inline: { 'self-managed': ownPolicies } });

  // Weakness: no single identity here can escalate. Together they can: a tester starts a build, the build
  // rewrites the policy of the fixtures role, and the tester assumes that role.
  development.role('qa-build', {
    trust: service('codebuild'),
    inline: { build: policy(allow('Artifacts', ['s3:GetObject', 's3:PutObject'], 'arn:aws:s3:::larkspur-dev-artifacts/*'), allow('Fixtures', ['iam:PutRolePolicy', 'iam:DeleteRolePolicy'], development.arn('role', 'qa-fixtures'))) },
  });
  development.resource(development.at('codebuild', 'project/qa-regression'), { type: 'codebuild:project', name: 'qa-regression', role: development.arn('role', 'qa-build') });
  development.role('qa-fixtures', { trust: trusts({ AWS: `arn:aws:iam::${development.id}:root` }), inline: { fixtures: policy(allow('Fixtures', ['dynamodb:BatchWriteItem'], development.at('dynamodb', 'table/qa-*'))) } });
  development.user('tess.vidal', { password: true, mfa: true, inline: { 'run-tests': policy(allow('Builds', ['codebuild:StartBuild', 'codebuild:BatchGetBuilds'], development.at('codebuild', 'project/qa-*')), allow('Fixtures', 'sts:AssumeRole', development.arn('role', 'qa-fixtures'))) } });
  development.role('payments-deploy', {
    path: '/deploy/', trust: trusts({ AWS: ciDeploy }),
    inline: { deploy: policy(allow('Functions', ['lambda:UpdateFunctionCode', 'lambda:GetFunction'], development.at('lambda', 'function:payments-*'))) },
    lastUsed: 0,
  });

  // ---------------------------------------------------------------- organization
  return {
    format: 'cloudgraph/v1',
    name: 'Larkspur Pay',
    asOf: LARKSPUR_AS_OF,
    region: 'us-east-1',
    organization: {
      id: ORG,
      managementAccountId: management.id,
      policies: [
        { id: 'p-FullAWSAccess', name: 'FullAWSAccess', type: 'SERVICE_CONTROL_POLICY', document: policy(allow('Full', '*')) },
        {
          id: 'p-baseline', name: 'organization-baseline', type: 'SERVICE_CONTROL_POLICY',
          document: policy(deny('StayInOrganization', 'organizations:LeaveOrganization'), deny('ProtectDetection', ['cloudtrail:StopLogging', 'cloudtrail:DeleteTrail', 'cloudtrail:PutEventSelectors', 'guardduty:DeleteDetector', 'guardduty:UpdateDetector', 'config:StopConfigurationRecorder', 'config:DeleteConfigurationRecorder'])),
        },
        {
          id: 'p-production', name: 'production-guardrails', type: 'SERVICE_CONTROL_POLICY',
          document: policy(deny('NoLongTermCredentials', ['iam:CreateUser', 'iam:CreateAccessKey', 'iam:CreateLoginProfile']), deny('ApprovedRegions', ['ec2:*', 'lambda:*', 'rds:*', 'ecs:*', 'sagemaker:*'], '*', { StringNotEquals: { 'aws:RequestedRegion': ['us-east-1', 'eu-west-1'] } })),
        },
        {
          id: 'p-data-perimeter', name: 'data-perimeter', type: 'RESOURCE_CONTROL_POLICY',
          document: policy({ Sid: 'OrganizationIdentitiesOnly', Effect: 'Deny', Principal: '*', Action: 's3:*', Resource: '*', Condition: { StringNotEqualsIfExists: { 'aws:PrincipalOrgID': ORG }, BoolIfExists: { 'aws:PrincipalIsAWSService': 'false' } } }),
        },
      ],
      root: {
        id: 'r-lark', name: 'Root', policies: ['p-FullAWSAccess', 'p-baseline'],
        accounts: [{ id: management.id, policies: ['p-FullAWSAccess'] }],
        units: [
          { id: 'ou-lark-security', name: 'Security', policies: ['p-FullAWSAccess'], accounts: [{ id: security.id, policies: ['p-FullAWSAccess'] }] },
          { id: 'ou-lark-platform', name: 'Platform', policies: ['p-FullAWSAccess'], accounts: [{ id: shared.id, policies: ['p-FullAWSAccess'] }] },
          {
            id: 'ou-lark-production', name: 'Production', policies: ['p-FullAWSAccess', 'p-production'],
            accounts: [{ id: production.id, policies: ['p-FullAWSAccess'] }, { id: data.id, policies: ['p-FullAWSAccess', 'p-data-perimeter'] }],
          },
          { id: 'ou-lark-development', name: 'Development', policies: ['p-FullAWSAccess'], accounts: [{ id: development.id, policies: ['p-FullAWSAccess'] }] },
        ],
      },
    },
    accounts: all.map((a) => a.build()),
    intent: { authorizedAdmins, trustedAccounts: [VENDOR], publicResources: [docsSite] },
  };
}
