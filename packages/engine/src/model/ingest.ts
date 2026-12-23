import { parseArn, shortName } from '../policy/arn.ts';
import { asArray, CompiledPolicy, type PolicyDocument, type PolicyKind, type PolicyRef } from '../policy/document.ts';
import { same } from './same.ts';
import { checkAuthorizationDetails, checkBundle, ShapeError } from './shape.ts';
import type {
  AccountInput,
  AuthorizationDetails,
  Bundle,
  InlinePolicy,
  OrganizationInput,
  OrgUnitInput,
  PolicyInput,
  ResourceInput,
} from './bundle.ts';
import type {
  AttachedPolicy,
  CredentialInfo,
  Environment,
  GuardrailLevel,
  Resource,
  Sensitivity,
} from './types.ts';

export class IngestError extends Error {
  override name = 'IngestError';
}

/** Accepts a CloudGraph bundle or the bare output of `aws iam get-account-authorization-details`. */
export function parseEnvironment(input: unknown): Environment {
  const value = typeof input === 'string' ? parseJson(input) : input;
  if (!value || typeof value !== 'object') throw new IngestError('Expected a JSON object.');
  if ('format' in value) {
    if (value.format !== 'cloudgraph/v1') throw new IngestError(`Unsupported format "${String(value.format)}".`);
    return ingest(value as Bundle);
  }
  if ('UserDetailList' in value || 'RoleDetailList' in value) return ingest(wrap(value as AuthorizationDetails));
  throw new IngestError(
    'Unrecognized file. Expected a CloudGraph snapshot, or the output of "aws iam get-account-authorization-details".',
  );
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text.replace(/^\ufeff/, '')); // Windows tools like to add a byte order mark
  } catch (error) {
    throw new IngestError(`Not valid JSON: ${(error as Error).message}`);
  }
}

function wrap(details: AuthorizationDetails): Bundle {
  structure(() => checkAuthorizationDetails(details, ''));
  const first = [...(details.RoleDetailList ?? []), ...(details.UserDetailList ?? [])][0];
  const id = first ? (parseArn(first.Arn)?.account ?? '') : '';
  if (!id) throw new IngestError('The file contains no users or roles.');
  const dates = [...(details.RoleDetailList ?? [])].map((r) => r.RoleLastUsed?.LastUsedDate ?? r.CreateDate ?? '');
  const latest = dates.sort().at(-1);
  return {
    format: 'cloudgraph/v1',
    name: `Account ${id}`,
    asOf: latest || new Date().toISOString(),
    accounts: [{ id, name: id, authorizationDetails: details }],
  };
}

const SENSITIVITIES: readonly string[] = ['public', 'internal', 'confidential', 'restricted'];

const structure = (check: () => void): void => {
  try {
    check();
  } catch (error) {
    throw error instanceof ShapeError ? new IngestError(error.message) : error;
  }
};

export function ingest(bundle: Bundle): Environment {
  structure(() => checkBundle(bundle, ''));
  if (bundle.accounts.length === 0) throw new IngestError('The snapshot has no accounts.');
  if (Number.isNaN(Date.parse(bundle.asOf))) throw new IngestError('"asOf" must be an ISO 8601 timestamp.');

  const warnings: string[] = [...(bundle.warnings ?? [])];
  const env: Environment = {
    name: bundle.name,
    asOf: new Date(bundle.asOf).toISOString(),
    region: bundle.region ?? 'us-east-1',
    orgId: bundle.organization?.id ?? null,
    accounts: new Map(),
    managedPolicies: new Map(),
    groups: new Map(),
    principals: new Map(),
    resources: new Map(),
    usage: new Map(),
    intent: {
      authorizedAdmins: bundle.intent?.authorizedAdmins ?? [],
      trustedAccounts: bundle.intent?.trustedAccounts ?? [],
      publicResources: bundle.intent?.publicResources ?? [],
    },
    warnings,
  };

  /** Parses and compiles once, so that a malformed policy is reported at load time and never analyzed. */
  const policy = (input: PolicyInput | null | undefined, ref: PolicyRef): AttachedPolicy | null => {
    if (input === null || input === undefined) return null;
    try {
      const document = decodePolicy(input);
      new CompiledPolicy(ref, document);
      const statements = asArray(document.Statement);
      if (!statements.length) throw new Error('it has no statements');
      if (statements.some((s) => [...Object.values(s), ...Object.values(s.Condition ?? {})].includes(null as never))) throw new Error('a part of a statement is null');
      return { ref, document };
    } catch (error) {
      warnings.push(`Ignored policy ${ref.name} (${ref.owner ?? ref.id}): ${(error as Error).message}`);
      return null;
    }
  };

  for (const account of bundle.accounts) ingestAccount(env, account, policy);
  if (bundle.organization) ingestOrganization(env, bundle.organization, policy);
  validate(env);
  return env;
}

type PolicyParser = (input: PolicyInput | null | undefined, ref: PolicyRef) => AttachedPolicy | null;

export function decodePolicy(input: PolicyInput): PolicyDocument {
  if (typeof input !== 'string') return input;
  const text = input.trimStart().startsWith('{') ? input : decodeURIComponent(input);
  return JSON.parse(text) as PolicyDocument;
}

function ingestAccount(env: Environment, input: AccountInput, policy: PolicyParser): void {
  const { warnings } = env;
  if (env.accounts.has(input.id)) warnings.push(`Account ${input.id} is in the snapshot twice. The parts were combined.`);
  env.accounts.set(input.id, {
    id: input.id,
    name: input.name,
    environment: input.environment ?? 'unknown',
    isManagement: false,
    orgPath: null,
    scps: [],
    rcps: [],
  });
  const details = input.authorizationDetails;
  if (details.IsTruncated || details.NextToken) warnings.push(`The authorization details of account ${input.id} are incomplete: they are one page of several.`);
  const partition = [...(details.RoleDetailList ?? []), ...(details.UserDetailList ?? [])].map((p) => parseArn(p.Arn)?.partition).find((p) => p !== undefined && p !== 'aws');
  if (partition) warnings.push(`Account ${input.id} is in the partition ${partition}, which is not supported. Paths in it will be missed.`);
  const put = <T extends { arn: string }>(map: Map<string, T>, item: T): void => {
    if (map.has(item.arn) && !same(map.get(item.arn), item)) warnings.push(`${item.arn} is in the snapshot twice, with different content. The last one counts.`);
    map.set(item.arn, item);
  };

  for (const p of details.Policies ?? []) {
    const versions = p.PolicyVersionList.flatMap((v) => {
      const parsed = policy(v.Document, { id: p.Arn, name: p.PolicyName, kind: 'managed' });
      return parsed ? [{ id: v.VersionId, document: parsed.document }] : [];
    });
    put(env.managedPolicies, {
      arn: p.Arn,
      name: p.PolicyName,
      awsManaged: parseArn(p.Arn)?.account === 'aws',
      defaultVersionId: p.DefaultVersionId,
      versions,
    });
  }

  const inline = (list: InlinePolicy[] | undefined, owner: string): AttachedPolicy[] =>
    (list ?? []).flatMap((p) => {
      const parsed = policy(p.PolicyDocument, {
        // An inline policy may be called "trust", which is the ID of the trust policy. IAM names have no parentheses.
        id: `${owner}|${p.PolicyName === 'trust' ? 'trust (inline)' : p.PolicyName}`,
        name: p.PolicyName,
        kind: 'identity',
        owner,
      });
      return parsed ? [parsed] : [];
    });

  const groupByName = new Map<string, string>();
  for (const g of details.GroupDetailList ?? []) {
    groupByName.set(g.GroupName, g.Arn);
    put(env.groups, {
      arn: g.Arn,
      name: g.GroupName,
      accountId: input.id,
      inline: inline(g.GroupPolicyList, g.Arn),
      attached: (g.AttachedManagedPolicies ?? []).map((a) => a.PolicyArn),
    });
  }

  const credentials = parseCredentialReport(input.credentialReport);
  if (input.credentialReport && !credentials) warnings.push(`The credential report of account ${input.id} was ignored: it is not CSV with a column "arn". The AWS CLI returns it encoded as base64, which has to be decoded first.`);
  for (const u of details.UserDetailList ?? []) {
    put(env.principals, {
      arn: u.Arn,
      kind: 'user',
      name: u.UserName,
      accountId: input.id,
      tags: tagMap(u.Tags),
      inline: inline(u.UserPolicyList, u.Arn),
      attached: (u.AttachedManagedPolicies ?? []).map((a) => a.PolicyArn),
      groups: (u.GroupList ?? []).flatMap((name) => {
        const arn = groupByName.get(name);
        if (!arn) warnings.push(`User ${u.UserName} belongs to group ${name}, which is not in the snapshot.`);
        return arn ? [arn] : [];
      }),
      boundary: u.PermissionsBoundary?.PermissionsBoundaryArn ?? null,
      trust: null,
      serviceLinked: false,
      credentials: credentials?.get(u.Arn) ?? null,
      lastUsedAt: null,
      ...(u.UserId ? { uniqueId: u.UserId } : {}),
    });
  }

  for (const r of details.RoleDetailList ?? []) {
    put(env.principals, {
      arn: r.Arn,
      kind: 'role',
      name: r.RoleName,
      accountId: input.id,
      tags: tagMap(r.Tags),
      inline: inline(r.RolePolicyList, r.Arn),
      attached: (r.AttachedManagedPolicies ?? []).map((a) => a.PolicyArn),
      groups: [],
      boundary: r.PermissionsBoundary?.PermissionsBoundaryArn ?? null,
      trust: policy(r.AssumeRolePolicyDocument, {
        id: `${r.Arn}|trust`,
        name: `${r.RoleName} trust policy`,
        kind: 'trust',
        owner: r.Arn,
      }),
      serviceLinked: r.Arn.includes(':role/aws-service-role/'),
      credentials: null,
      lastUsedAt: r.RoleLastUsed?.LastUsedDate ?? null,
      ...(r.RoleId ? { uniqueId: r.RoleId } : {}),
      instanceProfiles: (r.InstanceProfileList ?? []).map((p) => p.InstanceProfileName),
    });
  }

  for (const r of input.resources ?? []) put(env.resources, ingestResource(env, input.id, r, policy));
  for (const [arn, usage] of Object.entries(input.lastAccessed ?? {})) {
    env.usage.set(arn, { actions: usage.actions, resources: usage.resources ?? {}, uncertain: usage.uncertain ?? ('iam:PassRole' in usage.actions ? [] : ['iam:PassRole']) });
  }
}

function ingestResource(env: Environment, accountId: string, input: ResourceInput, policy: PolicyParser): Resource {
  const parsed = parseArn(input.arn);
  if (!parsed) throw new IngestError(`"${input.arn}" is not an ARN.`);
  const type = input.type ?? inferType(parsed.service, parsed.resource);
  const tags = input.tags ?? {};
  const tagged = Object.entries(tags).find(([k]) => k.toLowerCase().replaceAll(/[-_:]/g, '') === 'dataclassification')?.[1];
  const declared = input.sensitivity ?? tagged?.toLowerCase();
  if (declared !== undefined && !SENSITIVITIES.includes(declared)) {
    env.warnings.push(`${input.arn}: unknown sensitivity "${declared}", using the default for ${type}.`);
  }
  const collected = 'policy' in input;
  const name = input.name ?? shortName(input.arn);
  return {
    arn: input.arn,
    type,
    name,
    accountId,
    region: input.region ?? (parsed.region || env.region),
    tags,
    sensitivity: SENSITIVITIES.includes(declared ?? '') ? (declared as Sensitivity) : defaultSensitivity(type),
    policy: collected
      ? policy(input.policy, { id: `${input.arn}|policy`, name: `${name} policy`, kind: 'resource', owner: input.arn })
      : undefined,
    role: input.role ?? null,
    kmsKey: input.kmsKey ?? null,
    credentialsFor: input.credentialsFor ?? [],
    blockPublicAccess: input.blockPublicAccess ?? false,
    internetFacing: input.internetFacing ?? false,
  };
}

/** Services whose ARNs name the resource without its type. */
const UNTYPED: Record<string, string> = { s3: 'bucket', sqs: 'queue', sns: 'topic' };
const inferType = (service: string, resource: string): string => `${service}:${UNTYPED[service] ?? resource.split(/[:/]/)[0] ?? ''}`;

const defaultSensitivity = (type: string): Sensitivity => (type === 'secretsmanager:secret' ? 'confidential' : 'internal');

const tagMap = (tags: { Key: string; Value: string }[] | undefined): Record<string, string> =>
  Object.fromEntries((tags ?? []).map((t) => [t.Key, t.Value]));

function ingestOrganization(env: Environment, org: OrganizationInput, policy: PolicyParser): void {
  const kinds: Record<string, PolicyKind> = { SERVICE_CONTROL_POLICY: 'scp', RESOURCE_CONTROL_POLICY: 'rcp' };
  const policies = new Map<string, AttachedPolicy>();
  for (const p of org.policies) {
    const kind = kinds[p.type];
    const parsed = kind ? policy(p.document, { id: p.id, name: p.name, kind }) : null;
    if (parsed) policies.set(p.id, parsed);
  }
  const level = (target: string, ids: string[], kind: PolicyKind): GuardrailLevel | null => {
    const attached = ids.flatMap((id) => {
      const found = policies.get(id);
      if (!found) env.warnings.push(`${target}: attached policy ${id} is not defined in the snapshot.`);
      return found && found.ref.kind === kind ? [found] : [];
    });
    return attached.length ? { target, policies: attached } : null;
  };

  const visit = (unit: OrgUnitInput, path: string, scps: GuardrailLevel[], rcps: GuardrailLevel[]): void => {
    const here = `${path}${unit.id}/`;
    const add = (list: GuardrailLevel[], name: string, ids: string[], kind: PolicyKind): GuardrailLevel[] => {
      const next = level(name, ids, kind);
      return next ? [...list, next] : list;
    };
    const unitScps = add(scps, unit.name, unit.policies, 'scp');
    const unitRcps = add(rcps, unit.name, unit.policies, 'rcp');
    for (const a of unit.accounts ?? []) {
      const account = env.accounts.get(a.id);
      if (!account) {
        env.warnings.push(`Account ${a.id} is in the organization tree but was not collected.`);
        continue;
      }
      account.orgPath = here;
      account.isManagement = a.id === org.managementAccountId;
      account.scps = add(unitScps, account.name, a.policies, 'scp');
      account.rcps = add(unitRcps, account.name, a.policies, 'rcp');
    }
    for (const child of unit.units ?? []) visit(child, here, unitScps, unitRcps);
  };
  visit(org.root, `${org.id}/`, [], []);
}

/** IAM user names may contain commas, so quotes matter. */
const splitCsv = (row: string): string[] => [...row.matchAll(/(?:^|,)(?:"((?:[^"]|"")*)"|([^,]*))/g)].map((m) => m[1]?.replaceAll('""', '"') ?? m[2] ?? '');

function parseCredentialReport(csv: string | undefined): Map<string, CredentialInfo> | null {
  const result = new Map<string, CredentialInfo>();
  const [header = '', ...rows] = (csv ?? '').trim().split(/\r?\n/);
  const columns = splitCsv(header);
  if (!columns.includes('arn')) return null;
  for (const row of rows) {
    const cells = splitCsv(row);
    const get = (name: string): string | undefined => {
      const value = cells[columns.indexOf(name)];
      return value && !['N/A', 'no_information', 'not_supported'].includes(value) ? value : undefined;
    };
    const arn = get('arn');
    if (!arn) continue;
    const accessKeys = [1, 2].flatMap((n) => {
      if (get(`access_key_${n}_active`) !== 'true') return [];
      const key: CredentialInfo['accessKeys'][number] = { active: true };
      const createdAt = get(`access_key_${n}_last_rotated`);
      const lastUsedAt = get(`access_key_${n}_last_used_date`);
      if (createdAt) key.createdAt = createdAt;
      if (lastUsedAt) key.lastUsedAt = lastUsedAt;
      return [key];
    });
    result.set(arn, { console: get('password_enabled') === 'true', mfa: get('mfa_active') === 'true', accessKeys });
  }
  return result;
}

function validate(env: Environment): void {
  const missing = new Set<string>();
  const check = (arn: string): void => {
    const policy = env.managedPolicies.get(arn);
    if (!policy?.versions.some((v) => v.id === policy.defaultVersionId)) missing.add(arn);
  };
  for (const p of env.principals.values()) {
    p.attached.forEach(check);
    if (p.boundary) check(p.boundary);
  }
  for (const g of env.groups.values()) g.attached.forEach(check);
  for (const arn of missing) {
    env.warnings.push(`Policy ${arn} is in use but its document was not collected. It is treated as granting nothing.`);
  }
  for (const r of env.resources.values()) {
    if (r.role && !env.principals.has(r.role)) env.warnings.push(`${r.name}: execution role ${r.role} is not in the snapshot.`);
  }
}

/**
 * Copies the environment so that changes can be applied without touching the original. The maps are new and the
 * objects in them are shared, so whoever changes an object has to replace it. Comparing references then tells
 * cheaply what a change touched.
 */
export function cloneEnvironment(env: Environment): Environment {
  return {
    ...env,
    accounts: new Map(env.accounts),
    managedPolicies: new Map(env.managedPolicies),
    groups: new Map(env.groups),
    principals: new Map(env.principals),
    resources: new Map(env.resources),
    warnings: [...env.warnings],
  };
}
