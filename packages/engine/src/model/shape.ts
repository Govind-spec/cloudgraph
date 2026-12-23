import { parseArn } from '../policy/arn.ts';

/** Checks a value and throws with the exact place when it has the wrong form. */
type Check = (value: unknown, path: string) => void;

export class ShapeError extends Error {
  override name = 'ShapeError';
}

const fail = (path: string, expected: string): never => {
  throw new ShapeError(`${path || 'The file'} must be ${expected}.`);
};
const text: Check = (v, path) => void (typeof v === 'string' || fail(path, 'text'));
const flag: Check = (v, path) => void (typeof v === 'boolean' || fail(path, 'true or false'));
const arn: Check = (v, path) => void ((typeof v === 'string' && parseArn(v)) || fail(path, 'an ARN'));
/** The type and account in these ARNs decide how a request is evaluated. */
const iam = (type: string): Check => (v, path) =>
  void ((typeof v === 'string' && new RegExp(`^arn:[^:]+:iam::\\d{12}:${type}/.`).test(v)) || fail(path, `the ARN of an IAM ${type}`));
const account: Check = (v, path) => void ((typeof v === 'string' && /^\d{12}$/.test(v)) || fail(path, 'an AWS account ID, 12 digits as text'));
const list = (item: Check): Check => (v, path) => (Array.isArray(v) ? v.forEach((x, i) => item(x, `${path}[${i}]`)) : fail(path, 'a list'));
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const record = (item: Check): Check => (v, path) => {
  if (!isObject(v)) return fail(path, 'an object');
  for (const [k, x] of Object.entries(v)) item(x, `${path}[${JSON.stringify(k)}]`);
};
/** Fields ending in `?` may be missing or null. Fields that are not listed are ignored. */
const shape = (fields: Record<string, Check>): Check => {
  const entries = Object.entries(fields).map(([k, check]) => [k.replace(/\?$/, ''), k.endsWith('?'), check] as const);
  return (v, path) => {
    if (!isObject(v)) return fail(path, 'an object');
    for (const [name, optional, check] of entries) {
      const value = v[name];
      if (optional && (value === undefined || value === null)) continue;
      check(value, path ? `${path}.${name}` : name);
    }
  };
};
/** Policies are parsed one by one later. A single bad one is a warning, not a reason to refuse the file. */
const policy: Check = (v, path) => void (typeof v === 'string' || isObject(v) || fail(path, 'a policy document'));

const inline = list(shape({ PolicyName: text, PolicyDocument: policy }));
const entity = {
  'AttachedManagedPolicies?': list(shape({ PolicyArn: arn })),
  'PermissionsBoundary?': shape({ PermissionsBoundaryArn: arn }),
  'Tags?': list(shape({ Key: text, Value: text })),
};
const authorizationDetails = shape({
  'UserDetailList?': list(shape({ UserName: text, Arn: iam('user'), 'UserId?': text, 'UserPolicyList?': inline, 'GroupList?': list(text), ...entity })),
  'GroupDetailList?': list(shape({ GroupName: text, Arn: iam('group'), 'GroupPolicyList?': inline, ...entity })),
  'RoleDetailList?': list(shape({ RoleName: text, Arn: iam('role'), 'RoleId?': text, AssumeRolePolicyDocument: policy, 'RolePolicyList?': inline, 'RoleLastUsed?': shape({ 'LastUsedDate?': text }), 'InstanceProfileList?': list(shape({ InstanceProfileName: text })), ...entity })),
  'Policies?': list(shape({ PolicyName: text, Arn: arn, DefaultVersionId: text, PolicyVersionList: list(shape({ VersionId: text, Document: policy })) })),
});
const resource = shape({
  arn, 'type?': text, 'name?': text, 'region?': text, 'tags?': record(text), 'sensitivity?': text, 'policy?': policy, 'role?': iam('role'), 'kmsKey?': arn,
  'credentialsFor?': list(iam('user')), 'blockPublicAccess?': flag, 'internetFacing?': flag,
});
const usage = shape({ actions: record(text), 'resources?': record(list(text)), 'uncertain?': list(text) });
/** AWS allows five levels of units. A file with thousands would exhaust the stack, here and later. */
const MAX_UNIT_DEPTH = 20;
const unit = (depth: number): Check => (v, path) => shape({
  id: text, name: text, policies: list(text), 'units?': list(depth < MAX_UNIT_DEPTH ? unit(depth + 1) : (_, p) => fail(p, `at most ${MAX_UNIT_DEPTH} levels deep`)),
  'accounts?': list(shape({ id: account, policies: list(text) })),
})(v, path);

export const checkBundle: Check = shape({
  name: text, asOf: text, 'region?': text,
  accounts: list(shape({ id: account, name: text, 'environment?': text, authorizationDetails, 'credentialReport?': text, 'resources?': list(resource), 'lastAccessed?': record(usage) })),
  'organization?': shape({ id: text, managementAccountId: text, policies: list(shape({ id: text, name: text, type: text, document: policy })), root: unit(0) }),
  'intent?': shape({ 'authorizedAdmins?': list(text), 'trustedAccounts?': list(account), 'publicResources?': list(text) }),
  'warnings?': list(text),
});
export const checkAuthorizationDetails: Check = authorizationDetails;
