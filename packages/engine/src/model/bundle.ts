import type { PolicyDocument } from '../policy/document.ts';
import type { Account, Intent, Sensitivity, Usage } from './types.ts';

/**
 * The on-disk snapshot format. IAM data is stored verbatim as returned by
 * `aws iam get-account-authorization-details`, so a snapshot can be assembled with the AWS CLI alone.
 */
export interface Bundle {
  format: 'cloudgraph/v1';
  name: string;
  /** Time of collection. Relative ages and date conditions are evaluated against it, which keeps results reproducible. */
  asOf: string;
  region?: string;
  organization?: OrganizationInput;
  accounts: AccountInput[];
  intent?: Partial<Intent>;
  /** What could not be read when the snapshot was taken. */
  warnings?: string[];
}

export interface OrganizationInput {
  id: string;
  managementAccountId: string;
  policies: { id: string; name: string; type: 'SERVICE_CONTROL_POLICY' | 'RESOURCE_CONTROL_POLICY'; document: PolicyInput }[];
  root: OrgUnitInput;
}

export interface OrgUnitInput {
  id: string;
  name: string;
  /** IDs of attached SCPs and RCPs. */
  policies: string[];
  units?: OrgUnitInput[];
  accounts?: { id: string; policies: string[] }[];
}

export interface AccountInput {
  id: string;
  name: string;
  environment?: Account['environment'];
  authorizationDetails: AuthorizationDetails;
  /** Output of `aws iam get-credential-report`, decoded to CSV. */
  credentialReport?: string;
  resources?: ResourceInput[];
  /**
   * Keyed by principal ARN. Without `uncertain`, only iam:PassRole counts as unknown, because AWS never records it.
   * An empty list says that the record is complete.
   */
  lastAccessed?: Record<string, Pick<Usage, 'actions'> & Partial<Usage>>;
}

export interface ResourceInput {
  arn: string;
  type?: string;
  name?: string;
  region?: string;
  tags?: Record<string, string>;
  sensitivity?: Sensitivity;
  /** `null` when there is none. Left out when it could not be read. */
  policy?: PolicyInput | null;
  role?: string;
  kmsKey?: string;
  credentialsFor?: string[];
  blockPublicAccess?: boolean;
  internetFacing?: boolean;
}

/** Policies arrive as JSON (AWS CLI) or as a URL-encoded string (raw API). */
export type PolicyInput = PolicyDocument | string;

export interface AuthorizationDetails {
  UserDetailList?: UserDetail[];
  GroupDetailList?: GroupDetail[];
  RoleDetailList?: RoleDetail[];
  Policies?: PolicyDetail[];
  /** Set by the API and by `--max-items` when there is more than this page. */
  IsTruncated?: boolean;
  NextToken?: string;
}

export interface InlinePolicy {
  PolicyName: string;
  PolicyDocument: PolicyInput;
}

export interface AttachedManagedPolicy {
  PolicyName: string;
  PolicyArn: string;
}

interface EntityDetail {
  Path?: string;
  Arn: string;
  CreateDate?: string;
  AttachedManagedPolicies?: AttachedManagedPolicy[];
  PermissionsBoundary?: { PermissionsBoundaryType?: string; PermissionsBoundaryArn: string };
  Tags?: { Key: string; Value: string }[];
}

export interface UserDetail extends EntityDetail {
  UserName: string;
  UserId?: string;
  UserPolicyList?: InlinePolicy[];
  GroupList?: string[];
}

export interface GroupDetail extends EntityDetail {
  GroupName: string;
  GroupId?: string;
  GroupPolicyList?: InlinePolicy[];
}

export interface RoleDetail extends EntityDetail {
  RoleName: string;
  RoleId?: string;
  AssumeRolePolicyDocument: PolicyInput;
  RolePolicyList?: InlinePolicy[];
  InstanceProfileList?: { Arn: string; InstanceProfileName: string; Roles?: { Arn: string }[] }[];
  RoleLastUsed?: { LastUsedDate?: string; Region?: string };
}

export interface PolicyDetail {
  PolicyName: string;
  PolicyId?: string;
  Arn: string;
  Path?: string;
  DefaultVersionId: string;
  AttachmentCount?: number;
  IsAttachable?: boolean;
  PolicyVersionList: { VersionId: string; IsDefaultVersion: boolean; Document: PolicyInput; CreateDate?: string }[];
}
