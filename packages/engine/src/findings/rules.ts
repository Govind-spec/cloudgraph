/** The rule catalog. Every finding refers to one of these. */
export type Category = 'escalation' | 'exposure' | 'privilege' | 'combination' | 'guardrail' | 'hygiene';

export interface Rule {
  id: string;
  title: string;
  category: Category;
  /** What the rule reports and why it matters, independent of any one finding. */
  description: string;
  references: { label: string; url: string }[];
}

const doc = (label: string, page: string): Rule['references'][number] => ({ label, url: `https://docs.aws.amazon.com/${page}` });
const IAM = 'IAM/latest/UserGuide/';

const define = <K extends string>(table: Record<K, Omit<Rule, 'id'>>): Record<K, Rule> =>
  Object.fromEntries(Object.entries(table).map(([id, rule]) => [id, { id, ...(rule as Omit<Rule, 'id'>) }])) as Record<K, Rule>;

export const RULES = define({
  'ESC-01': {
    title: 'Path to administrator', category: 'escalation',
    description: 'An identity that is not meant to be an administrator can become one by using permissions it already holds.',
    references: [{ label: 'AWS privilege escalation paths (pathfinding.cloud)', url: 'https://pathfinding.cloud' }],
  },
  'ESC-02': {
    title: 'Path to sensitive data', category: 'escalation',
    description: 'An identity can reach data it has no direct permission to read, by taking control of another identity or workload first.',
    references: [{ label: 'AWS privilege escalation paths (pathfinding.cloud)', url: 'https://pathfinding.cloud' }],
  },
  'ESC-03': {
    title: 'Trust chain crosses environments', category: 'escalation',
    description: 'Every hop in a chain of roles was granted on purpose, but together they connect a less protected environment to a more protected one.',
    references: [doc('Role chaining', `${IAM}id_roles.html`)],
  },
  'ADM-01': {
    title: 'Unexpected administrator', category: 'privilege',
    description: 'An identity has administrator access and is not on the list of approved administrators.',
    references: [doc('Security best practices in IAM', `${IAM}best-practices.html`)],
  },
  'EXP-01': {
    title: 'Publicly accessible resource', category: 'exposure',
    description: 'Anyone on the internet can use the resource without credentials, and it is not marked as intentionally public.',
    references: [doc('Blocking public access to S3', 'AmazonS3/latest/userguide/access-control-block-public-access.html')],
  },
  'EXP-02': {
    title: 'Risky external trust', category: 'exposure',
    description: 'An account outside the organization can assume a role, and either the account is unknown or nothing protects against the confused deputy problem.',
    references: [doc('The confused deputy problem', `${IAM}confused-deputy.html`)],
  },
  'EXP-03': {
    title: 'Federated trust is too broad', category: 'exposure',
    description: 'A role trusts tokens from a public identity provider without pinning them to repositories you own.',
    references: [{ label: 'Configuring OpenID Connect in AWS (GitHub)', url: 'https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/configuring-openid-connect-in-amazon-web-services' }],
  },
  'EXP-04': {
    title: 'Shared with an unknown account', category: 'exposure',
    description: 'A resource policy grants access to an AWS account that is neither in the organization nor a known third party.',
    references: [doc('Cross-account policy evaluation', `${IAM}reference_policies_evaluation-logic-cross-account.html`)],
  },
  'EXC-01': {
    title: 'Unused privileged access', category: 'privilege',
    description: 'Privileged permissions are granted but were not used during the tracking period.',
    references: [doc('Refining permissions with last accessed information', `${IAM}access_policies_last-accessed.html`)],
  },
  'EXC-02': {
    title: 'Can pass any role to any service', category: 'privilege',
    description: 'iam:PassRole is not limited to specific roles or services, so any service this identity can configure may receive any role.',
    references: [doc('Granting permission to pass a role', `${IAM}id_roles_use_passrole.html`)],
  },
  'EXC-03': {
    title: 'Allow combined with NotAction', category: 'privilege',
    description: 'The statement allows everything except a short list, including services AWS has not released yet.',
    references: [doc('NotAction', `${IAM}reference_policies_elements_notaction.html`)],
  },
  'EXC-04': {
    title: 'Full control of a service', category: 'privilege',
    description: 'A policy grants every action of a service on every resource.',
    references: [doc('Grant least privilege', `${IAM}best-practices.html`)],
  },
  'EXC-05': {
    title: 'Can read every secret', category: 'privilege',
    description: 'Secret access is not limited to specific secrets, so it also covers those created in the future.',
    references: [doc('Secrets Manager policy examples', 'secretsmanager/latest/userguide/auth-and-access_examples.html')],
  },
  'CMB-01': {
    title: 'Can copy data out through snapshots', category: 'combination',
    description: 'Creating a snapshot and sharing it with another account moves a whole disk or database out without touching the network.',
    references: [doc('Sharing an EBS snapshot', 'ebs/latest/userguide/ebs-modifying-snapshot-permissions.html')],
  },
  'CMB-02': {
    title: 'Can switch off detection', category: 'combination',
    description: 'The identity can stop audit logging and threat detection, which hides whatever happens next.',
    references: [doc('CloudTrail security best practices', 'awscloudtrail/latest/userguide/best-practices-security.html')],
  },
  'CMB-03': {
    title: 'Can destroy data and its backups', category: 'combination',
    description: 'Production data and the backups needed to restore it can be deleted by the same identity.',
    references: [doc('AWS Backup Vault Lock', 'aws-backup/latest/devguide/vault-lock.html')],
  },
  'GRD-01': {
    title: 'Can remove its own permissions boundary', category: 'guardrail',
    description: 'A boundary only limits an identity for as long as the identity cannot change it.',
    references: [doc('Permissions boundaries', `${IAM}access_policies_boundaries.html`)],
  },
  'HYG-01': {
    title: 'Console access without MFA', category: 'hygiene',
    description: 'A password is the only thing protecting this account.',
    references: [doc('Multi-factor authentication', `${IAM}id_credentials_mfa.html`)],
  },
  'HYG-02': {
    title: 'Old access key', category: 'hygiene',
    description: 'A long-term access key has not been rotated for more than 90 days.',
    references: [doc('Managing access keys', `${IAM}id_credentials_access-keys.html`)],
  },
  'HYG-03': {
    title: 'Dormant privileged identity', category: 'hygiene',
    description: 'A privileged identity has not been used for more than 90 days, so misuse would be easy to miss.',
    references: [doc('Find unused credentials', `${IAM}id_credentials_finding-unused.html`)],
  },
});

export type RuleId = keyof typeof RULES;

export interface Combination {
  rule: RuleId;
  /** The actions are grouped by the ability they give. One of each group is needed. */
  abilities: { name: string; anyOf: string[] }[];
  /** Impact in a production account. */
  impact: number;
}

export const COMBINATIONS: Combination[] = [
  {
    rule: 'CMB-01', impact: 70,
    abilities: [
      { name: 'create a snapshot', anyOf: ['ec2:CreateSnapshot', 'ec2:CreateSnapshots'] },
      { name: 'share it', anyOf: ['ec2:ModifySnapshotAttribute'] },
    ],
  },
  {
    rule: 'CMB-01', impact: 70,
    abilities: [
      { name: 'create a database snapshot', anyOf: ['rds:CreateDBSnapshot', 'rds:CreateDBClusterSnapshot'] },
      { name: 'share it', anyOf: ['rds:ModifyDBSnapshotAttribute', 'rds:ModifyDBClusterSnapshotAttribute'] },
    ],
  },
  {
    rule: 'CMB-02', impact: 60,
    abilities: [
      { name: 'stop audit logs', anyOf: ['cloudtrail:StopLogging', 'cloudtrail:DeleteTrail', 'cloudtrail:PutEventSelectors'] },
      { name: 'stop threat detection', anyOf: ['guardduty:DeleteDetector', 'guardduty:UpdateDetector', 'config:StopConfigurationRecorder', 'config:DeleteConfigurationRecorder'] },
    ],
  },
  {
    rule: 'CMB-03', impact: 75,
    abilities: [
      { name: 'delete live data', anyOf: ['s3:DeleteObject', 'rds:DeleteDBInstance', 'rds:DeleteDBCluster', 'dynamodb:DeleteTable'] },
      { name: 'delete backups', anyOf: ['backup:DeleteRecoveryPoint', 'rds:DeleteDBSnapshot', 'rds:DeleteDBClusterSnapshot', 'dynamodb:DeleteBackup', 's3:DeleteObjectVersion'] },
    ],
  },
];
