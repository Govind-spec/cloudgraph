import type { PolicyDocument, PolicyRef } from '../policy/document.ts';

/** Where in the organization a policy hierarchy applies. Outermost first: root, OUs, account. */
export interface GuardrailLevel {
  target: string;
  policies: AttachedPolicy[];
}

export interface AttachedPolicy {
  ref: PolicyRef;
  document: PolicyDocument;
}

export interface Account {
  id: string;
  name: string;
  /** production, development, security … used for impact scoring. */
  environment: 'production' | 'staging' | 'development' | 'security' | 'shared' | 'management' | 'unknown';
  isManagement: boolean;
  /** `null` when the account is not known to be in an organization. */
  orgPath: string | null;
  scps: GuardrailLevel[];
  rcps: GuardrailLevel[];
}

export interface ManagedPolicy {
  arn: string;
  name: string;
  awsManaged: boolean;
  defaultVersionId: string;
  versions: { id: string; document: PolicyDocument }[];
}

export interface Group {
  arn: string;
  name: string;
  accountId: string;
  inline: AttachedPolicy[];
  attached: string[];
}

export interface CredentialInfo {
  console: boolean;
  mfa: boolean;
  accessKeys: { active: boolean; createdAt?: string; lastUsedAt?: string }[];
}

export interface Principal {
  arn: string;
  kind: 'user' | 'role';
  name: string;
  accountId: string;
  tags: Record<string, string>;
  inline: AttachedPolicy[];
  /** ARNs of attached managed policies. */
  attached: string[];
  /** ARNs of groups (users only). */
  groups: string[];
  boundary: string | null;
  trust: AttachedPolicy | null;
  serviceLinked: boolean;
  credentials: CredentialInfo | null;
  lastUsedAt: string | null;
  /** The AIDA… or AROA… identifier behind the ARN, when the export has it. Policies see it as aws:userid. */
  uniqueId?: string;
  /** Names of the instance profiles that hold the role. It cannot be deleted before it is taken out of them. */
  instanceProfiles?: string[];
}

export type Sensitivity = 'public' | 'internal' | 'confidential' | 'restricted';

export interface Resource {
  arn: string;
  /** `s3:bucket`, `lambda:function`, `secretsmanager:secret` … */
  type: string;
  name: string;
  accountId: string;
  region: string;
  tags: Record<string, string>;
  sensitivity: Sensitivity;
  /** `null` = the resource has no policy; `undefined` = it was not collected. */
  policy: AttachedPolicy | null | undefined;
  /** Execution or instance role that code running on the resource can use. */
  role: string | null;
  /** Customer managed KMS key protecting the data at rest. */
  kmsKey: string | null;
  /** Principals whose long-term credentials are stored in this resource. */
  credentialsFor: string[];
  blockPublicAccess: boolean;
  internetFacing: boolean;
}

/** Action-level last-accessed data (`iam generate-service-last-accessed-details --granularity ACTION_LEVEL`). */
export interface Usage {
  /** action (as cased in the catalog) → ISO timestamp of last use */
  actions: Record<string, string>;
  /** action → resource ARNs it was observed on, when CloudTrail data is available */
  resources: Record<string, string[]>;
  /**
   * Action patterns such as `s3:*` whose use the record cannot rule out. AWS reports management events only: reading
   * an object shows up as activity in S3 and nothing more, and iam:PassRole is not tracked at all.
   */
  uncertain: string[];
}

export interface Intent {
  /** Principals that are supposed to be administrators. */
  authorizedAdmins: string[];
  /** Accounts outside the organization that are known third parties. */
  trustedAccounts: string[];
  /** Resources that are public on purpose. */
  publicResources: string[];
}

export interface Environment {
  name: string;
  asOf: string;
  region: string;
  orgId: string | null;
  accounts: Map<string, Account>;
  managedPolicies: Map<string, ManagedPolicy>;
  groups: Map<string, Group>;
  principals: Map<string, Principal>;
  resources: Map<string, Resource>;
  usage: Map<string, Usage>;
  intent: Intent;
  /** Problems found while reading the input. They are surfaced, never swallowed. */
  warnings: string[];
}
