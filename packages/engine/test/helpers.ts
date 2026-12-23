import type { Bundle, OrganizationInput, ResourceInput, UserDetail, RoleDetail, PolicyDetail, GroupDetail } from '../src/model/bundle.ts';
import { ingest } from '../src/model/ingest.ts';
import type { Environment } from '../src/model/types.ts';
import { Authorizer, baseState, type Decision, type Query } from '../src/policy/authorizer.ts';
import type { PolicyDocument, RawStatement } from '../src/policy/document.ts';

export const A = '111111111111';
export const B = '222222222222';
export const user = (name: string, account = A): string => `arn:aws:iam::${account}:user/${name}`;
export const role = (name: string, account = A): string => `arn:aws:iam::${account}:role/${name}`;
export const managed = (name: string, account = A): string => `arn:aws:iam::${account}:policy/${name}`;

export const doc = (...Statement: RawStatement[]): PolicyDocument => ({ Version: '2012-10-17', Statement });
export const allow = (Action: string | string[], Resource: string | string[] = '*', extra: Partial<RawStatement> = {}): RawStatement => ({
  Effect: 'Allow',
  Action,
  Resource,
  ...extra,
});
export const deny = (Action: string | string[], Resource: string | string[] = '*', extra: Partial<RawStatement> = {}): RawStatement => ({
  Effect: 'Deny',
  Action,
  Resource,
  ...extra,
});
export const trust = (Principal: RawStatement['Principal'], extra: Partial<RawStatement> = {}): PolicyDocument =>
  doc({ Effect: 'Allow', Action: 'sts:AssumeRole', Principal, ...extra } as RawStatement);

export interface Spec {
  users?: Record<string, { policy?: PolicyDocument; attached?: string[]; groups?: string[]; boundary?: string; tags?: Record<string, string>; account?: string }>;
  roles?: Record<string, { policy?: PolicyDocument; attached?: string[]; trust?: PolicyDocument; boundary?: string; tags?: Record<string, string>; account?: string }>;
  groups?: Record<string, { policy?: PolicyDocument; attached?: string[] }>;
  policies?: Record<string, PolicyDocument | { versions: Record<string, PolicyDocument>; default: string }>;
  resources?: (ResourceInput & { account?: string })[];
  organization?: OrganizationInput;
  accounts?: string[];
  intent?: Bundle['intent'];
}

export function environment(spec: Spec): Environment {
  const accounts = spec.accounts ?? [A, B];
  const tags = (t: Record<string, string> | undefined): { Key: string; Value: string }[] =>
    Object.entries(t ?? {}).map(([Key, Value]) => ({ Key, Value }));
  const attach = (list: string[] | undefined, account: string): { PolicyName: string; PolicyArn: string }[] =>
    (list ?? []).map((p) => ({ PolicyName: p, PolicyArn: p.startsWith('arn:') ? p : managed(p, account) }));
  const bundle: Bundle = {
    format: 'cloudgraph/v1',
    name: 'test',
    asOf: '2026-06-01T00:00:00Z',
    accounts: accounts.map((id) => {
      const users = Object.entries(spec.users ?? {}).filter(([, u]) => (u.account ?? A) === id);
      const roles = Object.entries(spec.roles ?? {}).filter(([, r]) => (r.account ?? A) === id);
      return {
        id,
        name: id === A ? 'alpha' : id === B ? 'beta' : id,
        authorizationDetails: {
          UserDetailList: users.map(([name, u]): UserDetail => ({
            UserName: name,
            Arn: user(name, id),
            UserPolicyList: u.policy ? [{ PolicyName: 'inline', PolicyDocument: u.policy }] : [],
            AttachedManagedPolicies: attach(u.attached, id),
            GroupList: u.groups ?? [],
            Tags: tags(u.tags),
            ...(u.boundary ? { PermissionsBoundary: { PermissionsBoundaryArn: managed(u.boundary, id) } } : {}),
          })),
          RoleDetailList: roles.map(([name, r]): RoleDetail => ({
            RoleName: name,
            Arn: role(name, id),
            AssumeRolePolicyDocument: r.trust ?? trust({ Service: 'ec2.amazonaws.com' }),
            RolePolicyList: r.policy ? [{ PolicyName: 'inline', PolicyDocument: r.policy }] : [],
            AttachedManagedPolicies: attach(r.attached, id),
            Tags: tags(r.tags),
            ...(r.boundary ? { PermissionsBoundary: { PermissionsBoundaryArn: managed(r.boundary, id) } } : {}),
          })),
          GroupDetailList:
            id === A
              ? Object.entries(spec.groups ?? {}).map(([name, g]): GroupDetail => ({
                  GroupName: name,
                  Arn: `arn:aws:iam::${id}:group/${name}`,
                  GroupPolicyList: g.policy ? [{ PolicyName: 'inline', PolicyDocument: g.policy }] : [],
                  AttachedManagedPolicies: attach(g.attached, id),
                }))
              : [],
          Policies: Object.entries(spec.policies ?? {}).map(([name, p]): PolicyDetail => {
            const versions = 'versions' in p ? p.versions : { v1: p };
            const def = 'versions' in p ? p.default : 'v1';
            return {
              PolicyName: name,
              Arn: managed(name, id),
              DefaultVersionId: def,
              PolicyVersionList: Object.entries(versions).map(([VersionId, Document]) => ({
                VersionId,
                IsDefaultVersion: VersionId === def,
                Document,
              })),
            };
          }),
        },
        resources: (spec.resources ?? []).filter((r) => (r.account ?? A) === id),
      };
    }),
    ...(spec.organization ? { organization: spec.organization } : {}),
    ...(spec.intent ? { intent: spec.intent } : {}),
  };
  return ingest(bundle);
}

/** Evaluates as `arn` in its unmodified state. */
export function decide(env: Environment, arn: string, action: string, resource: string, context?: Query['context']): Decision {
  const principal = env.principals.get(arn);
  if (!principal) throw new Error(`no principal ${arn}`);
  return new Authorizer(env).decide({
    subject: { type: 'principal', state: baseState(principal) },
    action,
    resource,
    ...(context ? { context } : {}),
  });
}

/** One user with one inline policy, which is enough for most evaluation tests. */
export function verdict(policy: PolicyDocument, action: string, resource: string, context?: Query['context']): string {
  const env = environment({ users: { alice: { policy } } });
  return decide(env, user('alice'), action, resource, context).verdict;
}

export const organization = (
  scps: Record<string, PolicyDocument>,
  attach: { root?: string[]; ou?: string[]; account?: string[] },
  options: { management?: string; rcps?: Record<string, PolicyDocument>; member?: string } = {},
): OrganizationInput => ({
  id: 'o-test',
  managementAccountId: options.management ?? B,
  policies: [
    { id: 'full', name: 'FullAWSAccess', type: 'SERVICE_CONTROL_POLICY', document: doc(allow('*')) },
    ...Object.entries(scps).map(([id, document]) => ({ id, name: id, type: 'SERVICE_CONTROL_POLICY' as const, document })),
    ...Object.entries(options.rcps ?? {}).map(([id, document]) => ({ id, name: id, type: 'RESOURCE_CONTROL_POLICY' as const, document })),
  ],
  root: {
    id: 'r-root',
    name: 'Root',
    policies: attach.root ?? ['full'],
    accounts: [{ id: options.management ?? B, policies: ['full'] }],
    units: [
      {
        id: 'ou-workloads',
        name: 'Workloads',
        policies: attach.ou ?? ['full'],
        accounts: [{ id: options.member ?? A, policies: attach.account ?? ['full'] }],
      },
    ],
  },
});
