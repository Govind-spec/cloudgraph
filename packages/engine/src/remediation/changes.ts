import { same } from '../model/same.ts';
import type { AttachedPolicy, Environment, Principal, Resource } from '../model/types.ts';
import { nameOf } from '../findings/names.ts';
import { parseArn, shortName } from '../policy/arn.ts';
import type { PolicyDocument } from '../policy/document.ts';
import { EXTERNAL_ID_PLACEHOLDER } from './edits.ts';
import { defaultDocument, inlineFits } from './limits.ts';

/** One concrete difference between two environments, with the commands that bring it about. */
export interface Change {
  title: string;
  /** What is changed: a policy, a principal or a resource. */
  target: string;
  account: string;
  before: PolicyDocument | null;
  after: PolicyDocument | null;
  /** AWS CLI commands. Steps that need a value only the owner has are comments. Empty when AWS offers no single command. */
  commands: string[];
  /** What the commands read. It has to be saved under this name, next to them. */
  file: { name: string; content: unknown } | null;
}

type Kind = 'user' | 'role' | 'group';
interface Owner { arn: string; accountId: string; name: string }
interface Holder { inline: AttachedPolicy[]; attached: string[] }

/** Names come from the snapshot, which may not be trustworthy, and these commands are meant to be pasted into a shell. */
const sh = (value: string): string => (/^[\w+=,.@:/-]+$/.test(value) ? value : `'${value.replaceAll("'", `'\\''`)}'`);

/** A shell comment. It has to stay on one line, whatever the names in it contain. */
const note = (text: string): string => `# ${text.replaceAll(/[\u0000-\u001f\u007f\u0085\u2028\u2029]+/g, ' ')}`;

/** The document in the form of a file. The name is made safe, so that it needs no quotes and stays in its directory. */
const save = (name: string, content: unknown): NonNullable<Change['file']> => ({ name: `${name.replaceAll(/[^\w+=,.@-]/g, '_')}.policy.json`, content });

/** Derives the changes from the environments themselves, so that what is shown is exactly what was analyzed. */
export function changesBetween(before: Environment, after: Environment): Change[] {
  const changes: Change[] = [];
  const push = (target: string, account: string, title: string, commands: string[] = [], b: PolicyDocument | null = null, a: PolicyDocument | null = null, file: Change['file'] = null): void => {
    changes.push({ title, target, account, before: b, after: a, commands, file });
  };
  const name = (id: string): string => nameOf(before.principals.has(id) || before.groups.has(id) || before.resources.has(id) ? before : after, id);

  const inline = (owner: Owner, kind: Kind, b: AttachedPolicy[], a: AttachedPolicy[], removals: boolean): void => {
    for (const id of new Set([...b, ...a].map((p) => p.ref.id))) {
      if (a.some((p) => p.ref.id === id) === removals) continue;
      const old = b.find((p) => p.ref.id === id);
      const next = a.find((p) => p.ref.id === id);
      if (same(old?.document, next?.document)) continue;
      const policy = (old ?? next)?.ref.name ?? '';
      const target = `--${kind}-name ${sh(owner.name)} --policy-name ${sh(policy)}`;
      const file = next ? save(policy, next.document) : null;
      push(
        id, owner.accountId, !next ? `Remove inline policy ${policy} from ${name(owner.arn)}` : `${old ? 'Update' : 'Add'} inline policy ${policy} on ${name(owner.arn)}`,
        [file ? `aws iam put-${kind}-policy ${target} --policy-document file://${file.name}` : `aws iam delete-${kind}-policy ${target}`],
        old?.document ?? null, next?.document ?? null, file,
      );
    }
  };
  const attached = (owner: Owner, kind: Kind, b: string[], a: string[], removals: boolean): void => {
    const [verb, link, list, other] = removals ? ['detach', 'from', b, a] as const : ['attach', 'to', a, b] as const;
    for (const p of list) if (!other.includes(p)) push(owner.arn, owner.accountId, `${verb === 'attach' ? 'Attach' : 'Detach'} ${shortName(p)} ${link} ${name(owner.arn)}`, [`aws iam ${verb}-${kind}-policy --${kind}-name ${sh(owner.name)} --policy-arn ${sh(p)}`]);
  };

  /**
   * Whatever replaces a policy comes before its removal, so that nothing loses access in between. Inline policies are
   * the exception when IAM would not accept the old and the new ones at the same time.
   */
  const policies = (owner: Owner & Holder, kind: Kind, next: Holder): void => {
    const between = [...owner.inline.filter((p) => !next.inline.some((x) => x.ref.id === p.ref.id)), ...next.inline];
    const crowded = !inlineFits(kind, between);
    if (crowded) inline(owner, kind, owner.inline, next.inline, true);
    inline(owner, kind, owner.inline, next.inline, false);
    attached(owner, kind, owner.attached, next.attached, false);
    if (!crowded) inline(owner, kind, owner.inline, next.inline, true);
    attached(owner, kind, owner.attached, next.attached, true);
  };

  for (const [arn, old] of before.principals) {
    const next = after.principals.get(arn);
    if (next === old) continue;
    const from = changes.length;
    if (!next) push(arn, old.accountId, `Delete ${old.kind} ${name(arn)}`, deletion(old));
    else {
      policies(old, old.kind, next);
      const membership = (g: string, verb: string): string[] => [`aws iam ${verb} --user-name ${sh(old.name)} --group-name ${sh(shortName(g))}`];
      for (const g of next.groups) if (!old.groups.includes(g)) push(arn, old.accountId, `Add ${name(arn)} to group ${shortName(g)}`, membership(g, 'add-user-to-group'));
      for (const g of old.groups) if (!next.groups.includes(g)) push(arn, old.accountId, `Remove ${name(arn)} from group ${shortName(g)}`, membership(g, 'remove-user-from-group'));
      if (old.boundary !== next.boundary) {
        push(arn, old.accountId, next.boundary ? `Set the boundary of ${name(arn)} to ${shortName(next.boundary)}` : `Remove the boundary of ${name(arn)}`,
          [next.boundary ? `aws iam put-${old.kind}-permissions-boundary --${old.kind}-name ${sh(old.name)} --permissions-boundary ${sh(next.boundary)}` : `aws iam delete-${old.kind}-permissions-boundary --${old.kind}-name ${sh(old.name)}`]);
      }
      if (!same(old.trust?.document, next.trust?.document)) {
        const file = next.trust ? save(`${old.name}-trust`, next.trust.document) : null;
        push(`${arn}|trust`, old.accountId, file ? `Update the trust policy of ${name(arn)}` : `The trust policy of ${name(arn)} is not in the second snapshot`, file ? trustCommands(old.name, file) : [], old.trust?.document ?? null, next.trust?.document ?? null, file);
      }
      if (old.credentials && next.credentials) credentials(old, next.credentials.accessKeys.length, next.credentials.mfa);
      if (!same(old.tags, next.tags)) push(arn, old.accountId, `Change the tags of ${name(arn)}`);
    }
    if (isPermissionSet(arn)) for (const c of changes.slice(from)) viaIdentityCenter(c, name(arn));
  }
  function credentials(old: Principal, keys: number, mfa: boolean): void {
    const [had, who] = [old.credentials?.accessKeys.length ?? 0, name(old.arn)];
    if (had && !keys) {
      push(old.arn, old.accountId, `Delete the access ${had > 1 ? 'keys' : 'key'} of ${who}`, [`aws iam list-access-keys --user-name ${sh(old.name)}`, note(`For each key listed: aws iam delete-access-key --user-name ${sh(old.name)} --access-key-id KEY_ID`)]);
    } else if (keys !== had) push(old.arn, old.accountId, `${keys > had ? 'Create' : 'Delete'} an access key of ${who}`);
    if (mfa && !old.credentials?.mfa) {
      push(old.arn, old.accountId, `Enroll an MFA device for ${who}`, [
        `aws iam create-virtual-mfa-device --virtual-mfa-device-name ${sh(old.name)} --outfile qr.png --bootstrap-method QRCodePNG`,
        note(`Then, with two consecutive codes from the device: aws iam enable-mfa-device --user-name ${sh(old.name)} --serial-number DEVICE_ARN --authentication-code1 CODE --authentication-code2 NEXT_CODE`),
      ]);
    } else if (!mfa && old.credentials?.mfa) push(old.arn, old.accountId, `Remove the MFA device of ${who}`);
  }
  for (const [arn, p] of after.principals) if (!before.principals.has(arn)) push(arn, p.accountId, `Create ${p.kind} ${name(arn)}`, [], null, p.trust?.document ?? null);

  for (const [arn, old] of before.groups) {
    const next = after.groups.get(arn);
    if (!next) push(arn, old.accountId, `Delete group ${old.name}`);
    else if (next !== old) policies(old, 'group', next);
  }
  for (const [arn, g] of after.groups) if (!before.groups.has(arn)) push(arn, g.accountId, `Create group ${g.name}`);

  for (const [arn, old] of before.managedPolicies) {
    const next = after.managedPolicies.get(arn);
    if (next === old) continue;
    const account = parseArn(arn)?.account ?? '';
    const [b, a] = [defaultDocument(old) ?? null, defaultDocument(next) ?? null];
    if (!next) {
      if (!old.awsManaged) push(arn, account, `Delete managed policy ${old.name}`, [], b);
      continue;
    }
    const gone = old.versions.map((v) => v.id).filter((id) => !next.versions.some((x) => x.id === id));
    const drop = (ids: string[]): string[] => ids.map((id) => `aws iam delete-policy-version --policy-arn ${sh(arn)} --version-id ${sh(id)}`);
    if (!same(b, a)) {
      const file = a && save(old.name, a);
      // A policy has at most five versions, so unused ones make room first. The old default can only go once it is replaced.
      push(arn, account, `Update managed policy ${old.name}`, file && !old.awsManaged ? [
        ...drop(gone.filter((id) => id !== old.defaultVersionId)),
        `aws iam create-policy-version --policy-arn ${sh(arn)} --policy-document file://${file.name} --set-as-default`,
        ...drop(gone.filter((id) => id === old.defaultVersionId)),
      ] : [], b, a, file);
    } else if (gone.length) push(arn, account, `Delete unused ${gone.length > 1 ? `versions ${gone.join(', ')}` : `version ${gone[0]}`} of ${old.name}`, drop(gone));
    else if (next.versions.length > old.versions.length) push(arn, account, `Add an unused version to ${old.name}`);
  }
  for (const [arn, p] of after.managedPolicies) if (!before.managedPolicies.has(arn) && !p.awsManaged) push(arn, parseArn(arn)?.account ?? '', `Create managed policy ${p.name}`, [], null, defaultDocument(p) ?? null);

  for (const [arn, old] of before.resources) {
    const next = after.resources.get(arn);
    if (next === old) continue;
    if (!next) {
      push(arn, old.accountId, `Remove ${old.type} ${old.name}`);
      continue;
    }
    if (old.blockPublicAccess !== next.blockPublicAccess) {
      push(arn, old.accountId, `Turn ${next.blockPublicAccess ? 'on' : 'off'} Block Public Access for ${old.name}`, next.blockPublicAccess ? [`aws s3api put-public-access-block --bucket ${sh(bucketName(arn))} --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true`] : []);
    }
    if (!same(old.policy?.document, next.policy?.document)) {
      const [commands, file] = resourcePolicyCommands(old, next.policy?.document ?? null);
      const title = next.policy ? `Update the policy of ${old.name}` : next.policy === null ? `Remove the policy of ${old.name}` : `The policy of ${old.name} is not in the second snapshot`;
      push(`${arn}|policy`, old.accountId, title, next.policy === undefined ? [] : commands, old.policy?.document ?? null, next.policy?.document ?? null, file);
    }
    if (old.role !== next.role) push(arn, old.accountId, next.role ? `Let ${old.name} run as ${name(next.role)}` : `Take the role away from ${old.name}`);
    if (!same(old.tags, next.tags)) push(arn, old.accountId, `Change the tags of ${old.name}`);
  }
  for (const [arn, r] of after.resources) if (!before.resources.has(arn)) push(arn, r.accountId, `Add ${r.type} ${r.name}`, [], null, r.policy?.document ?? null);

  const [guardrails, now] = [guardrailsOf(before), guardrailsOf(after)];
  for (const [id, { policy, account, targets }] of guardrails) {
    const next = now.get(id);
    if (next && !same(policy.document, next.policy.document)) {
      const file = save(policy.ref.name, next.policy.document);
      push(id, account, `Update ${policy.ref.name}`, [`aws organizations update-policy --policy-id ${sh(id)} --content file://${file.name}`], policy.document, next.policy.document, file);
    }
    for (const t of targets) if (!next?.targets.has(t)) push(id, account, `Detach ${policy.ref.name} from ${t}`);
  }
  for (const [id, { policy, account, targets }] of now) for (const t of targets) if (!guardrails.get(id)?.targets.has(t)) push(id, account, `Attach ${policy.ref.name} to ${t}`, [], null, policy.document);
  return changes;
}

/** Every SCP and RCP with the places it is attached to. */
function guardrailsOf(env: Environment): Map<string, { policy: AttachedPolicy; account: string; targets: Set<string> }> {
  const result: ReturnType<typeof guardrailsOf> = new Map();
  for (const a of env.accounts.values()) {
    for (const level of [...a.scps, ...a.rcps]) {
      for (const policy of level.policies) {
        const entry = result.get(policy.ref.id) ?? { policy, account: a.id, targets: new Set() };
        entry.targets.add(level.target);
        result.set(policy.ref.id, entry);
      }
    }
  }
  return result;
}

const isPermissionSet = (arn: string): boolean => arn.includes(':role/aws-reserved/sso.amazonaws.com/');

/** IAM Identity Center owns the roles it creates, and overwrites them from the permission set. */
function viaIdentityCenter(change: Change, role: string): void {
  const set = role.replace(/ \(SSO\)$/, '');
  change.commands = [
    note(`IAM Identity Center manages this role. Make the change in the permission set ${set}, then provision it again: ${change.title}.`),
    ...(change.after ? [note('The inline policy of the permission set has to become the document below.')] : []),
  ];
  change.title = `Change the permission set ${set} in IAM Identity Center: ${change.title[0]?.toLowerCase()}${change.title.slice(1)}`;
}

/** The external ID is a secret between two companies, so the commands stop until the owner has set it. */
function trustCommands(role: string, file: NonNullable<Change['file']>): string[] {
  const update = `aws iam update-assume-role-policy --role-name ${sh(role)} --policy-document`;
  if (!JSON.stringify(file.content).includes(EXTERNAL_ID_PLACEHOLDER)) return [`${update} file://${file.name}`];
  return [
    note('Set EXTERNAL_ID to the value you agreed on with the vendor. Without it, the next command stops.'),
    `: "\${EXTERNAL_ID:?is not set}" && ${update} "$(sed "s|${EXTERNAL_ID_PLACEHOLDER}|$EXTERNAL_ID|" ./${file.name})"`,
  ];
}

/** AWS refuses to delete an identity that something is still attached to. */
function deletion(p: Principal): string[] {
  const flag = `--${p.kind}-name ${sh(p.name)}`;
  const user = p.kind === 'user';
  return [
    ...(p.instanceProfiles ?? []).map((i) => `aws iam remove-role-from-instance-profile --instance-profile-name ${sh(i)} ${flag}`),
    ...p.groups.map((g) => `aws iam remove-user-from-group ${flag} --group-name ${sh(shortName(g))}`),
    ...p.attached.map((a) => `aws iam detach-${p.kind}-policy ${flag} --policy-arn ${sh(a)}`),
    ...p.inline.map((i) => `aws iam delete-${p.kind}-policy ${flag} --policy-name ${sh(i.ref.name)}`),
    ...(user && p.credentials?.console !== false ? [`aws iam delete-login-profile ${flag}`] : []),
    ...(user ? [
      `aws iam list-access-keys ${flag}`, note(`For each key listed: aws iam delete-access-key ${flag} --access-key-id KEY_ID`),
      `aws iam list-mfa-devices ${flag}`, note(`For each device listed: aws iam deactivate-mfa-device ${flag} --serial-number DEVICE_ARN`),
      note('Signing certificates, SSH keys and service-specific credentials have to be deleted as well, if there are any.'),
    ] : []),
    `aws iam delete-${p.kind} ${flag}`,
  ];
}

/** The name of a resource in the snapshot is for display. */
const bucketName = (arn: string): string => parseArn(arn)?.resource ?? arn;

function resourcePolicyCommands({ type, arn, name }: Resource, document: PolicyDocument | null): [string[], Change['file']] {
  const file = document && save(shortName(arn), document);
  switch (type) {
    case 's3:bucket':
      return [[file ? `aws s3api put-bucket-policy --bucket ${sh(bucketName(arn))} --policy file://${file.name}` : `aws s3api delete-bucket-policy --bucket ${sh(bucketName(arn))}`], file];
    case 'sqs:queue': {
      const url = `"$(aws sqs get-queue-url --queue-name ${sh(shortName(arn))} --query QueueUrl --output text)"`;
      // The policy is one attribute among others, and its value is text.
      const attributes = file && { ...file, content: { Policy: JSON.stringify(document) } };
      return [[`aws sqs set-queue-attributes --queue-url ${url} --attributes ${file ? `file://${file.name}` : `'{"Policy":""}'`}`], attributes];
    }
    case 'kms:key':
      return [[file ? `aws kms put-key-policy --key-id ${sh(arn)} --policy file://${file.name}` : note('A key cannot be without a policy. Decide with its owner who should administer it.')], file];
    case 'secretsmanager:secret':
      return [[file ? `aws secretsmanager put-resource-policy --secret-id ${sh(arn)} --resource-policy file://${file.name}` : `aws secretsmanager delete-resource-policy --secret-id ${sh(arn)}`], file];
    case 'dynamodb:table':
      return [[file ? `aws dynamodb put-resource-policy --resource-arn ${sh(arn)} --policy file://${file.name}` : `aws dynamodb delete-resource-policy --resource-arn ${sh(arn)}`], file];
    default:
      return [[note(`Update the resource policy of ${name} (${arn}) in the service that owns it`)], file];
  }
}
