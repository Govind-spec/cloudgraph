import type { AccountInput, Bundle, GroupDetail, PolicyDetail, ResourceInput, RoleDetail, UserDetail } from '../model/bundle.ts';
import type { Account, Usage } from '../model/types.ts';
import type { PolicyDocument, RawStatement } from '../policy/document.ts';

/**
 * A small language for writing synthetic accounts. It produces the same JSON that the AWS CLI returns,
 * so simulated and real environments go through exactly the same code.
 */
type List = string | string[];
export type Conditions = NonNullable<RawStatement['Condition']>;

export const policy = (...Statement: RawStatement[]): PolicyDocument => ({ Version: '2012-10-17', Statement });

const statement = (Effect: 'Allow' | 'Deny') => (Sid: string, Action: List, Resource: List = '*', Condition?: Conditions): RawStatement => ({
  Sid, Effect, Action, Resource, ...(Condition ? { Condition } : {}),
});
export const allow = statement('Allow');
export const deny = statement('Deny');

export const trusts = (Principal: RawStatement['Principal'], Condition?: Conditions, Action = 'sts:AssumeRole'): PolicyDocument =>
  policy({ Effect: 'Allow', Principal: Principal as NonNullable<RawStatement['Principal']>, Action, ...(Condition ? { Condition } : {}) });
export const service = (name: string): PolicyDocument => trusts({ Service: `${name}.amazonaws.com` });

/** What an identity did: a list of actions, or actions with the resources they touched. Days are counted back from the snapshot. */
export type Used = Record<string, { daysAgo?: number; on?: string[] } | number>;

interface EntityOptions {
  path?: string;
  inline?: Record<string, PolicyDocument>;
  attach?: string[];
  boundary?: string;
  tags?: Record<string, string>;
  used?: Used;
}

export interface UserOptions extends EntityOptions {
  groups?: string[];
  password?: boolean;
  mfa?: boolean;
  /** Age in days of each active access key, with the number of days since it was last used. */
  keys?: { age: number; used?: number }[];
}

export interface RoleOptions extends EntityOptions {
  trust: PolicyDocument;
  /** Days since the role was last used. `null` = never. */
  lastUsed?: number | null;
}

const DAY = 86_400_000;

export class AccountBuilder {
  readonly id: string;
  readonly name: string;
  readonly environment: Account['environment'];
  private readonly asOf: number;
  private readonly users: UserDetail[] = [];
  private readonly roles: RoleDetail[] = [];
  private readonly groups: GroupDetail[] = [];
  private readonly policies = new Map<string, PolicyDetail>();
  private readonly resources: ResourceInput[] = [];
  private readonly usage: Record<string, Pick<Usage, 'actions'> & Partial<Usage>> = {};
  private readonly report: string[] = [];

  constructor(id: string, name: string, environment: Account['environment'], asOf: string) {
    this.id = id;
    this.name = name;
    this.environment = environment;
    this.asOf = Date.parse(asOf);
  }

  arn(kind: 'user' | 'role' | 'policy' | 'group', name: string): string {
    return `arn:aws:iam::${this.id}:${kind}/${name}`;
  }

  /** ARN of a regional resource in this account. */
  at(serviceName: string, resource: string, region = 'us-east-1'): string {
    return `arn:aws:${serviceName}:${region}:${this.id}:${resource}`;
  }

  daysAgo(days: number): string {
    return new Date(this.asOf - days * DAY).toISOString().replace('.000Z', '+00:00');
  }

  managed(name: string, document: PolicyDocument, older: PolicyDocument[] = []): string {
    const arn = this.arn('policy', name);
    this.define(arn, [document, ...older]);
    return arn;
  }

  /** Includes an AWS managed policy, as get-account-authorization-details does for those in use. */
  awsManaged(name: string, document: PolicyDocument, path = ''): string {
    const arn = `arn:aws:iam::aws:policy/${path}${name}`;
    if (!this.policies.has(arn)) this.define(arn, [document]);
    return arn;
  }

  /** Versions are given newest first. The newest one is the default. */
  private define(arn: string, versions: PolicyDocument[]): void {
    const name = arn.slice(arn.lastIndexOf('/') + 1);
    this.policies.set(arn, {
      PolicyName: name,
      PolicyId: `ANPA${idFor(arn)}`,
      Arn: arn,
      Path: '/',
      DefaultVersionId: `v${versions.length}`,
      AttachmentCount: 0,
      IsAttachable: true,
      PolicyVersionList: versions.map((Document, i) => ({ Document, VersionId: `v${versions.length - i}`, IsDefaultVersion: i === 0 })),
    });
  }

  private entity(arn: string, o: EntityOptions): Pick<RoleDetail, 'Arn' | 'Path' | 'AttachedManagedPolicies' | 'PermissionsBoundary' | 'Tags'> {
    if (o.used) {
      const actions: Record<string, string> = {};
      const resources: Record<string, string[]> = {};
      for (const [action, detail] of Object.entries(o.used)) {
        const { daysAgo = 1, on } = typeof detail === 'number' ? { daysAgo: detail } : { ...detail };
        actions[action] = this.daysAgo(daysAgo);
        if (on) resources[action] = on;
      }
      this.usage[arn] = { actions, ...(Object.keys(resources).length ? { resources } : {}), uncertain: [] }; // simulated records are complete
    }
    for (const p of o.attach ?? []) {
      const found = this.policies.get(p);
      if (!found) throw new Error(`${arn}: policy ${p} is not defined in ${this.name}`);
      found.AttachmentCount = (found.AttachmentCount ?? 0) + 1;
    }
    return {
      Path: o.path ?? '/',
      Arn: arn,
      AttachedManagedPolicies: (o.attach ?? []).map((PolicyArn) => ({ PolicyName: PolicyArn.slice(PolicyArn.lastIndexOf('/') + 1), PolicyArn })),
      ...(o.boundary ? { PermissionsBoundary: { PermissionsBoundaryType: 'Policy', PermissionsBoundaryArn: o.boundary } } : {}),
      Tags: Object.entries(o.tags ?? {}).map(([Key, Value]) => ({ Key, Value })),
    };
  }

  private inline(o: EntityOptions): { PolicyName: string; PolicyDocument: PolicyDocument }[] {
    return Object.entries(o.inline ?? {}).map(([PolicyName, PolicyDocument]) => ({ PolicyName, PolicyDocument }));
  }

  user(name: string, o: UserOptions = {}): string {
    const arn = this.arn('user', `${(o.path ?? '/').slice(1)}${name}`);
    this.users.push({
      ...this.entity(arn, o), UserName: name, UserId: `AIDA${idFor(arn)}`, CreateDate: this.daysAgo(400),
      UserPolicyList: this.inline(o), GroupList: o.groups ?? [],
    });
    const cells = (o.keys ?? []).concat().slice(0, 2);
    const key = (i: number): string[] => {
      const k = cells[i];
      return k ? ['true', this.daysAgo(k.age), k.used === undefined ? 'N/A' : this.daysAgo(k.used)] : ['false', 'N/A', 'N/A'];
    };
    this.report.push([name, arn, this.daysAgo(400), String(o.password ?? false), String(o.mfa ?? false), ...key(0), ...key(1)].join(','));
    return arn;
  }

  role(name: string, o: RoleOptions): string {
    const arn = this.arn('role', `${(o.path ?? '/').slice(1)}${name}`);
    this.roles.push({
      ...this.entity(arn, o), RoleName: name, RoleId: `AROA${idFor(arn)}`, CreateDate: this.daysAgo(500),
      AssumeRolePolicyDocument: o.trust, RolePolicyList: this.inline(o), InstanceProfileList: [],
      RoleLastUsed: o.lastUsed === null ? {} : { LastUsedDate: this.daysAgo(o.lastUsed ?? 1), Region: 'us-east-1' },
    });
    return arn;
  }

  group(name: string, o: Pick<EntityOptions, 'inline' | 'attach'> = {}): string {
    const arn = this.arn('group', name);
    const { AttachedManagedPolicies = [] } = this.entity(arn, o);
    this.groups.push({ Path: '/', GroupName: name, GroupId: `AGPA${idFor(arn)}`, Arn: arn, GroupPolicyList: this.inline(o), AttachedManagedPolicies });
    return arn;
  }

  resource(arn: string, o: Omit<ResourceInput, 'arn'> = {}): string {
    this.resources.push({ arn, policy: null, ...o });
    return arn;
  }

  bucket(name: string, o: Omit<ResourceInput, 'arn'> = {}): string {
    return this.resource(`arn:aws:s3:::${name}`, { blockPublicAccess: true, ...o });
  }

  build(): AccountInput {
    const header = 'user,arn,user_creation_time,password_enabled,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date';
    return {
      id: this.id,
      name: this.name,
      environment: this.environment,
      authorizationDetails: { UserDetailList: this.users, GroupDetailList: this.groups, RoleDetailList: this.roles, Policies: [...this.policies.values()] },
      ...(this.report.length ? { credentialReport: [header, ...this.report].join('\n') } : {}),
      resources: this.resources,
      ...(Object.keys(this.usage).length ? { lastAccessed: this.usage } : {}),
    };
  }
}

/** A stable, obviously artificial entity id. */
function idFor(text: string): string {
  let h = 0x811c9dc5;
  let id = '';
  for (let i = 0; i < 16; i++) {
    for (let j = 0; j < text.length; j++) h = Math.imul(h ^ text.charCodeAt(j) ^ i, 0x01000193);
    id += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[(h >>> 7) % 32];
  }
  return `SIM${id}`;
}

export type { Bundle };
