import { execFileSync } from 'node:child_process';
import type { AccountInput, AuthorizationDetails, Bundle, OrganizationInput, OrgUnitInput, ResourceInput } from '@cloudgraph/engine';

/**
 * Takes a snapshot with the AWS CLI that is already installed and signed in. CloudGraph never sees credentials.
 * Every call only reads. Secrets are listed, their values are never fetched.
 */
export interface CollectOptions {
  /** One per account. `null` uses the default credentials. */
  profiles: (string | null)[];
  usage: boolean;
  name: string;
  log: (line: string) => void;
}

type Json = Record<string, unknown>;
type Aws = <T = Json>(...args: string[]) => T;

/** Errors that mean "there is none" rather than "it failed". */
const ABSENT = /NoSuchBucketPolicy|NoSuchPublicAccessBlockConfiguration|ServerSideEncryptionConfigurationNotFoundError|NoSuchTagSet|ResourceNotFoundException|AWSOrganizationsNotInUseException/;

export function collect({ profiles, usage, name, log }: CollectOptions): Bundle {
  const accounts: AccountInput[] = [];
  const warnings: string[] = [];
  let organization: OrganizationInput | undefined;
  let region: string | undefined;
  let unread: string | undefined;
  for (const profile of profiles) {
    const aws = client(profile);
    const { Account: id } = aws<{ Account: string }>('sts', 'get-caller-identity');
    log(`Account ${id}${profile ? ` (profile ${profile})` : ''}`);
    const attempt: Attempt = (what, fallback, fn, absent = fallback) => {
      try {
        return fn();
      } catch (error) {
        const reason = (error as Error).message.split('\n').find((l) => l.trim()) ?? 'unknown error';
        if (ABSENT.test(reason)) return absent;
        log(`  Skipped ${what}: ${reason}`);
        // Only the code, because the full text can differ from run to run, and snapshots are compared.
        warnings.push(`Account ${id}: ${what} could not be read (${/\((\w+)\) when calling/.exec(reason)?.[1] ?? 'error'}).`);
        return fallback;
      }
    };

    log('  Identities and policies');
    const authorizationDetails = aws<AuthorizationDetails>('iam', 'get-account-authorization-details');
    const credentialReport = attempt('the credential report', undefined, () => report(aws));
    const here = regionOf(profile);
    region ??= here;
    log(`  Resources in ${here ?? 'the default region'}, and S3 buckets everywhere. Other regions are not looked at.`);
    const resources = collectResources(aws, attempt, id);
    const account: AccountInput = { id, name: attempt('the account alias', id, () => aws<{ AccountAliases: string[] }>('iam', 'list-account-aliases').AccountAliases[0] ?? id), authorizationDetails, resources, ...(credentialReport ? { credentialReport } : {}) };
    if (usage) {
      log('  Last-accessed data');
      account.lastAccessed = lastAccessed(aws, authorizationDetails, attempt);
    }
    accounts.push(account);
    const found = attempt<OrganizationInput | 'elsewhere' | undefined>('the organization', undefined, () => collectOrganization(aws, id));
    if (found === 'elsewhere') unread ??= 'The policies of the organization were not read, because they are only visible in the management account. They may block some of what is reported.';
    else organization ??= found;
  }
  if (!organization && unread) {
    log(`${unread} Add a profile for that account to include them.`);
    warnings.push(unread);
  }
  return { format: 'cloudgraph/v1', name, asOf: new Date().toISOString(), ...(region ? { region } : {}), accounts, ...(organization ? { organization } : {}), warnings };
}

/** The region that the AWS CLI uses for this profile. It is not part of any answer from AWS. */
function regionOf(profile: string | null): string | undefined {
  const set = process.env['AWS_REGION'] ?? process.env['AWS_DEFAULT_REGION'];
  if (set) return set;
  try {
    return execFileSync('aws', ['configure', 'get', 'region', ...(profile ? ['--profile', profile] : [])], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim() || undefined;
  } catch {
    return undefined; // not configured
  }
}

/** `execFile` with an argument list: names from the account never pass through a shell. */
function client(profile: string | null): Aws {
  return <T>(...args: string[]): T => {
    try {
      const text = execFileSync('aws', [...args, '--output', 'json', '--no-cli-pager', ...(profile ? ['--profile', profile] : [])], { encoding: 'utf8', maxBuffer: 512 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] });
      return (text.trim() ? JSON.parse(text) : {}) as T;
    } catch (error) {
      const e = error as NodeJS.ErrnoException & { stderr?: string };
      if (e.code === 'ENOENT') throw new Error('The AWS CLI is not installed. See https://aws.amazon.com/cli/.', { cause: error });
      throw new Error(e.stderr?.trim() || e.message, { cause: error });
    }
  };
}

const sleep = (ms: number): void => void Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

function report(aws: Aws): string {
  for (let i = 0; i < 20; i++) {
    if (aws<{ State: string }>('iam', 'generate-credential-report').State === 'COMPLETE') break;
    sleep(1000);
  }
  return Buffer.from(aws<{ Content: string }>('iam', 'get-credential-report').Content, 'base64').toString('utf8');
}

/** Runs a call that may fail. `absent` is the result when AWS says that there is no such thing, which is not a failure. */
type Attempt = <T>(what: string, fallback: T, fn: () => T, absent?: T) => T;

/** `null` when there is no policy. Left out when it could not be read, because then nobody knows. */
const policyField = (policy: string | null | undefined): Pick<ResourceInput, 'policy'> => (policy === undefined ? {} : { policy });

function collectResources(aws: Aws, attempt: Attempt, accountId: string): ResourceInput[] {
  const resources: ResourceInput[] = [];
  const tagsOf = (tags: { Key: string; Value: string }[] | undefined): Record<string, string> => Object.fromEntries((tags ?? []).map((t) => [t.Key, t.Value]));

  interface PublicAccess { PublicAccessBlockConfiguration: Record<string, boolean> }
  const forAccount = attempt<PublicAccess | undefined>('the public access block of the account', undefined, () => aws<PublicAccess>('s3control', 'get-public-access-block', '--account-id', accountId));
  for (const { Name } of attempt('S3 buckets', [], () => aws<{ Buckets: { Name: string }[] }>('s3api', 'list-buckets').Buckets)) {
    const get = <T>(command: string, what: string): T | undefined => attempt<T | undefined>(`${what} of ${Name}`, undefined, () => aws<T>('s3api', command, '--bucket', Name));
    // S3 applies whatever is stricter, setting by setting.
    const access = [forAccount, get<PublicAccess>('get-public-access-block', 'the public access block')];
    const blocks = (setting: string): boolean => access.some((a) => a?.PublicAccessBlockConfiguration[setting] === true);
    const policy = attempt<string | null | undefined>(`the policy of ${Name}`, undefined, () => aws<{ Policy: string }>('s3api', 'get-bucket-policy', '--bucket', Name).Policy, null);
    const encryption = get<{ ServerSideEncryptionConfiguration: { Rules: { ApplyServerSideEncryptionByDefault?: { KMSMasterKeyID?: string } }[] } }>('get-bucket-encryption', 'the encryption');
    const key = encryption?.ServerSideEncryptionConfiguration.Rules[0]?.ApplyServerSideEncryptionByDefault?.KMSMasterKeyID;
    resources.push({
      arn: `arn:aws:s3:::${Name}`, tags: tagsOf(get<{ TagSet: { Key: string; Value: string }[] }>('get-bucket-tagging', 'the tags')?.TagSet),
      ...policyField(policy), blockPublicAccess: blocks('BlockPublicPolicy') && blocks('RestrictPublicBuckets'),
      ...(key?.startsWith('arn:') ? { kmsKey: key } : {}),
    });
  }

  for (const f of attempt('Lambda functions', [], () => aws<{ Functions: { FunctionArn: string; Role: string }[] }>('lambda', 'list-functions').Functions)) {
    const url = attempt(`the URLs of ${f.FunctionArn}`, [], () => aws<{ FunctionUrlConfigs: { AuthType: string }[] }>('lambda', 'list-function-url-configs', '--function-name', f.FunctionArn).FunctionUrlConfigs);
    resources.push({ arn: f.FunctionArn, role: f.Role, internetFacing: url.some((u) => u.AuthType === 'NONE') });
  }

  const profiles = new Map(attempt('instance profiles', [], () => aws<{ InstanceProfiles: { Arn: string; Roles: { Arn: string }[] }[] }>('iam', 'list-instance-profiles').InstanceProfiles).map((p) => [p.Arn, p.Roles[0]?.Arn]));
  interface Instance { InstanceId: string; PublicIpAddress?: string; IamInstanceProfile?: { Arn: string }; Tags?: { Key: string; Value: string }[]; State?: { Name: string } }
  for (const r of attempt('EC2 instances', [], () => aws<{ Reservations: { OwnerId: string; Instances: (Instance & { Placement: { AvailabilityZone: string } })[] }[] }>('ec2', 'describe-instances').Reservations)) {
    for (const i of r.Instances) {
      const role = i.IamInstanceProfile && profiles.get(i.IamInstanceProfile.Arn);
      if (!role || i.State?.Name === 'terminated') continue;
      const tags = tagsOf(i.Tags);
      resources.push({ arn: `arn:aws:ec2:${i.Placement.AvailabilityZone.replace(/[a-z]$/, '')}:${r.OwnerId}:instance/${i.InstanceId}`, name: tags['Name'] ?? i.InstanceId, tags, role, internetFacing: i.PublicIpAddress !== undefined });
    }
  }

  for (const s of attempt('secrets', [], () => aws<{ SecretList: { ARN: string; Name: string; KmsKeyId?: string; Tags?: { Key: string; Value: string }[] }[] }>('secretsmanager', 'list-secrets').SecretList)) {
    const policy = attempt<string | null | undefined>(`the policy of ${s.Name}`, undefined, () => aws<{ ResourcePolicy?: string }>('secretsmanager', 'get-resource-policy', '--secret-id', s.ARN).ResourcePolicy ?? null, null);
    resources.push({ arn: s.ARN, name: s.Name, tags: tagsOf(s.Tags), ...policyField(policy), ...(s.KmsKeyId?.startsWith('arn:') ? { kmsKey: s.KmsKeyId } : {}) });
  }

  for (const k of attempt('KMS keys', [], () => aws<{ Keys: { KeyId: string; KeyArn: string }[] }>('kms', 'list-keys').Keys)) {
    const meta = attempt(`key ${k.KeyId}`, null, () => aws<{ KeyMetadata: { KeyManager: string; KeyState: string } }>('kms', 'describe-key', '--key-id', k.KeyId).KeyMetadata);
    if (meta?.KeyManager !== 'CUSTOMER') continue;
    const policy = attempt<string | undefined>(`the policy of key ${k.KeyId}`, undefined, () => aws<{ Policy: string }>('kms', 'get-key-policy', '--key-id', k.KeyId, '--policy-name', 'default').Policy);
    resources.push({ arn: k.KeyArn, ...(policy ? { policy } : {}) });
  }

  for (const table of attempt('DynamoDB tables', [], () => aws<{ TableNames: string[] }>('dynamodb', 'list-tables').TableNames)) {
    const info = attempt(`table ${table}`, null, () => aws<{ Table: { TableArn: string; SSEDescription?: { KMSMasterKeyArn?: string } } }>('dynamodb', 'describe-table', '--table-name', table).Table);
    if (info) resources.push({ arn: info.TableArn, ...(info.SSEDescription?.KMSMasterKeyArn ? { kmsKey: info.SSEDescription.KMSMasterKeyArn } : {}) });
  }
  return resources;
}

function collectOrganization(aws: Aws, caller: string): OrganizationInput | 'elsewhere' | undefined {
  const { Organization } = aws<{ Organization: { Id: string; MasterAccountId: string } }>('organizations', 'describe-organization');
  if (Organization.MasterAccountId !== caller) return 'elsewhere'; // policies can only be read there, or by a delegated administrator
  const types = ['SERVICE_CONTROL_POLICY', 'RESOURCE_CONTROL_POLICY'] as const;
  const root = aws<{ Roots: { Id: string; Name: string; PolicyTypes: { Type: string; Status: string }[] }[] }>('organizations', 'list-roots').Roots[0];
  if (!root) return undefined;
  const enabled = types.filter((t) => root.PolicyTypes.some((p) => p.Type === t && p.Status === 'ENABLED'));
  const policies = enabled.flatMap((type) => aws<{ Policies: { Id: string; Name: string }[] }>('organizations', 'list-policies', '--filter', type).Policies.map((p) => ({
    id: p.Id, name: p.Name, type, document: aws<{ Policy: { Content: string } }>('organizations', 'describe-policy', '--policy-id', p.Id).Policy.Content,
  })));
  const attached = (target: string): string[] => enabled.flatMap((type) => aws<{ Policies: { Id: string }[] }>('organizations', 'list-policies-for-target', '--target-id', target, '--filter', type).Policies.map((p) => p.Id));
  const unit = (id: string, name: string): OrgUnitInput => ({
    id, name, policies: attached(id),
    accounts: aws<{ Accounts: { Id: string }[] }>('organizations', 'list-accounts-for-parent', '--parent-id', id).Accounts.map((a) => ({ id: a.Id, policies: attached(a.Id) })),
    units: aws<{ OrganizationalUnits: { Id: string; Name: string }[] }>('organizations', 'list-organizational-units-for-parent', '--parent-id', id).OrganizationalUnits.map((u) => unit(u.Id, u.Name)),
  });
  return { id: Organization.Id, managementAccountId: Organization.MasterAccountId, policies, root: unit(root.Id, root.Name) };
}

interface AccessDetails {
  JobStatus: string;
  IsTruncated?: boolean;
  Marker?: string;
  ServicesLastAccessed?: { ServiceNamespace: string; TrackedActionsLastAccessed?: { ActionName: string; LastAccessedTime?: string }[]; LastAuthenticated?: string }[];
}

function lastAccessed(aws: Aws, details: AuthorizationDetails, attempt: Attempt): NonNullable<AccountInput['lastAccessed']> {
  const result: NonNullable<AccountInput['lastAccessed']> = {};
  const arns = [...(details.UserDetailList ?? []), ...(details.RoleDetailList ?? [])].map((p) => p.Arn).filter((arn) => !arn.includes(':role/aws-service-role/'));
  const jobs = arns.flatMap((arn) => attempt<[string, string][]>(`usage of ${arn}`, [], () => [[arn, aws<{ JobId: string }>('iam', 'generate-service-last-accessed-details', '--arn', arn, '--granularity', 'ACTION_LEVEL').JobId]]));
  for (const [arn, job] of jobs) {
    attempt(`usage of ${arn}`, undefined, () => {
      const page = (marker?: string): AccessDetails => aws<AccessDetails>('iam', 'get-service-last-accessed-details', '--job-id', job, ...(marker ? ['--marker', marker] : []));
      let data = page();
      for (let i = 0; data.JobStatus === 'IN_PROGRESS' && i < 30; i++) {
        sleep(1000);
        data = page();
      }
      if (data.JobStatus !== 'COMPLETED') throw new Error(`the report did not finish (${data.JobStatus})`);
      const services = [...(data.ServicesLastAccessed ?? [])];
      // The AWS CLI does not follow the pages of this command. A service that is missing would look unused.
      while (data.IsTruncated) {
        if (!data.Marker) throw new Error('the report is incomplete');
        data = page(data.Marker);
        services.push(...(data.ServicesLastAccessed ?? []));
      }
      const actions = Object.fromEntries(services.flatMap((s) => (s.TrackedActionsLastAccessed ?? []).flatMap((a) => (a.LastAccessedTime ? [[`${s.ServiceNamespace}:${a.ActionName}`, a.LastAccessedTime]] : []))));
      // AWS tracks management events only. Reading an object, for example, shows as activity in S3 and nothing more,
      // so in every service that was used at all, the other actions count as possibly used. PassRole is never tracked.
      result[arn] = { actions, uncertain: ['iam:PassRole', ...services.filter((s) => s.LastAuthenticated).map((s) => `${s.ServiceNamespace}:*`)] };
    });
  }
  return result;
}
