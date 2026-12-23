import { AttackEngine } from '../attack/engine.ts';
import { findAction } from '../catalog/catalog.ts';
import type { TracedPath } from '../findings/analyze.ts';
import { stableId } from '../findings/ids.ts';
import { list, nameOf } from '../findings/names.ts';
import { ANY_ACCOUNT } from '../findings/outsiders.ts';
import { grantedActions } from '../findings/privileges.ts';
import type { Finding } from '../findings/types.ts';
import type { Environment, Principal } from '../model/types.ts';
import { asArray, type PolicyDocument, type PrincipalElement } from '../policy/document.ts';
import type { Decision } from '../policy/authorizer.ts';
import { covers, literalPattern, parsePattern } from '../policy/pattern.ts';
import { changesBetween } from './changes.ts';
import { applyEdits, type Edit } from './edits.ts';
import { defaultDocument, exceedsLimits } from './limits.ts';
import { isUncertain } from '../model/usage.ts';
import { grants, objectLevel, overlap, synthesize } from './synthesize.ts';

/** A way to stop something, with an estimate of what it costs the people who have to carry it out. */
export interface Fix {
  id: string;
  title: string;
  rationale: string;
  edits: Edit[];
  /** Relative effort and risk of the change itself. */
  effort: number;
  /** Set when nothing is known about how the permission is used. */
  unverified: boolean;
  /** Identities whose permissions change. */
  affects: string[];
  /** Approved administrators who would lose something. Somebody has decided that they may have it, so this is never automatic. */
  reduces: string[];
}

/** A key or role that was not used for this long counts as idle. */
export const IDLE_DAYS = 90;
const DAY = 86_400_000;

/** Every way of breaking a path that can be derived from its own evidence. */
export function fixesForPath(engine: AttackEngine, trace: TracedPath): Fix[] {
  const { env } = engine;
  const fixes: (Fix | null)[] = [];
  for (const step of trace.steps) {
    fixes.push(dormant(env, step.actor), dormant(env, step.target));
    for (const check of step.checks) fixes.push(...cuts(env, check));
    if (step.technique === 'set-default-policy-version') {
      fixes.push(fix(`Delete old versions of ${nameOf(env, step.target)}`, 'An unused version is only one API call away from being in force again.', [{ op: 'delete-policy-versions', policy: step.target }], 0.4, false, []));
    }
    if (step.technique === 'stored-credentials') {
      for (const arn of env.resources.get(step.target)?.credentialsFor ?? []) fixes.push(dropKeys(env, arn));
    }
    if (step.technique === 'remove-boundary') fixes.push(protectBoundary(env, step.target));
  }
  const { goal } = trace.path;
  if (goal.type === 'admin') fixes.push(rightSize(env, goal.via));
  else for (const step of trace.steps) if (step.technique === 'read-data') fixes.push(rightSize(env, step.actor));
  return usable(engine, fixes);
}

/** The usual remedy for findings that are not about a path. */
export function fixesForFinding(engine: AttackEngine, finding: Finding): Fix[] {
  const { env } = engine;
  const subject = finding.subjects[0] ?? '';
  const single = finding.subjects.length === 1;
  const name = nameOf(env, subject);
  const accounts = finding.outsiders.filter((o) => o.startsWith('external:account:')).map((o) => o.slice('external:account:'.length));
  const everybody = accounts.map((a) => (a === ANY_ACCOUNT ? '*' : a));
  switch (finding.rule) {
    case 'ADM-01':
    case 'EXC-01':
    case 'CMB-01':
    case 'CMB-02':
    case 'CMB-03':
      return usable(engine, single ? [rightSize(env, subject)] : []);
    case 'EXP-01':
      return usable(engine, [
        env.resources.get(subject)?.type === 's3:bucket'
          ? fix(`Block public access to ${name}`, 'Removes the public statement, and stops the next one from taking effect.', [{ op: 'block-public-access', resource: subject }], 0.5, true, [])
          : fix(`Remove public access to ${name}`, 'Removes the statements that let in callers from anywhere.', [{ op: 'untrust', policy: `${subject}|policy`, principals: ['*'] }], 0.5, true, []),
      ]);
    case 'EXP-02':
      return usable(engine, [
        dormant(env, subject),
        accounts.every((a) => env.intent.trustedAccounts.includes(a))
          ? fix(`Require an external ID for ${name}`, 'The vendor passes a value that is unique to you, so that no other customer can ask it to use your role. Agree on the value with the vendor first.', [{ op: 'require-external-id', role: subject, accounts }], 0.7, true, [subject])
          : untrust(env, subject, everybody),
      ]);
    case 'EXP-03':
      return usable(engine, [fix(`Pin ${name} to your own repositories`, 'A slash after the organization name is what separates your repositories from look-alikes.', [{ op: 'pin-federated-subject', role: subject }], 0.4, false, [subject])]);
    case 'EXP-04':
      return usable(engine, [fix(`Stop sharing ${name} with ${list(accounts)}`, 'The account is neither in the organization nor a known third party.', [{ op: 'untrust', policy: `${subject}|policy`, principals: everybody }], 0.6, true, [])]);
    case 'EXC-02':
    case 'EXC-05': {
      const action = finding.rule === 'EXC-02' ? 'iam:PassRole' : 'secretsmanager:GetSecretValue';
      return usable(engine, finding.evidence.map((e) => narrow(env, action, e.policyId, null)));
    }
    case 'GRD-01':
      return usable(engine, [protectBoundary(env, subject)]);
    case 'HYG-01':
      return usable(engine, [fix(`Enroll an MFA device for ${name}`, 'A stolen password alone no longer works.', [{ op: 'require-mfa', user: subject }], 0.3, false, [subject])]);
    case 'HYG-02': {
      const idle = (env.principals.get(subject)?.credentials?.accessKeys ?? []).every((k) => ageOf(env, k.lastUsedAt) > IDLE_DAYS);
      return usable(engine, idle ? [dropKeys(env, subject)] : []);
    }
    case 'HYG-03':
      return usable(engine, [dormant(env, subject)]);
    default:
      return [];
  }
}

function fix(title: string, rationale: string, edits: Edit[], effort: number, unverified: boolean, affects: string[]): Fix {
  return { id: stableId(JSON.stringify(edits)), title, rationale, edits, effort, unverified, affects, reduces: [] };
}

/** Leaves out policies that IAM would refuse and edits that change nothing, and marks what an approved administrator would lose. */
function usable(engine: AttackEngine, fixes: (Fix | null)[]): Fix[] {
  const { env } = engine;
  const unique = new Map(fixes.flatMap((f) => (f ? [[f.id, f] as const] : [])));
  return [...unique.values()].flatMap((f) => {
    const next = applyEdits(env, f.edits);
    if (exceedsLimits(env, next) || changesBetween(env, next).length === 0) return [];
    const admins = f.edits.some((e) => REDUCES.has(e.op)) ? f.affects.filter((a) => env.intent.authorizedAdmins.includes(a)) : [];
    if (!admins.length) return [f];
    const after = new AttackEngine(next);
    const reduces = admins.filter((a) => !keepsEverything(engine, after, a));
    return [reduces.length ? { ...f, reduces, rationale: `${f.rationale} This also takes permissions from ${list(reduces.map((a) => nameOf(env, a)))}, approved as administrator.` } : f];
  });
}

const REDUCES: ReadonlySet<Edit['op']> = new Set(['restrict', 'deny', 'right-size', 'delete-principal']);

/** An administrator does not lose anything when a policy shrinks that grants a part of what they have anyway. */
function keepsEverything(before: AttackEngine, after: AttackEngine, admin: string): boolean {
  const [old, now] = [before.env.principals.get(admin), after.env.principals.get(admin)];
  return old !== undefined && now !== undefined && before.isAdmin(old) === 'full' && after.isAdmin(now) === 'full' && grantedActions(before, old).size === grantedActions(after, now).size;
}

const fits = (env: Environment, edits: readonly Edit[]): boolean => !exceedsLimits(env, applyEdits(env, edits));

const ageOf = (env: Environment, iso: string | null | undefined): number => (iso ? (Date.parse(env.asOf) - Date.parse(iso)) / DAY : Infinity);

function dormant(env: Environment, arn: string): Fix | null {
  const p = env.principals.get(arn);
  if (p?.kind !== 'role' || p.serviceLinked || !p.lastUsedAt || ageOf(env, p.lastUsedAt) <= IDLE_DAYS) return null;
  return fix(`Delete the unused role ${nameOf(env, arn)}`, `It was last used ${Math.floor(ageOf(env, p.lastUsedAt))} days ago.`, [{ op: 'delete-principal', principal: arn }], 0.5, false, [arn]);
}

function dropKeys(env: Environment, arn: string): Fix | null {
  const p = env.principals.get(arn);
  if (!p?.credentials?.accessKeys.length) return null;
  const recent = Math.min(...p.credentials.accessKeys.map((k) => ageOf(env, k.lastUsedAt)));
  return fix(
    `Delete the access keys of ${nameOf(env, arn)}`,
    recent > IDLE_DAYS ? 'The keys are not in use.' : `The keys were used ${Math.floor(recent)} days ago, so move whatever uses them to a role first.`,
    [{ op: 'delete-access-keys', user: arn }], recent > IDLE_DAYS ? 0.6 : 2.2, false, [arn],
  );
}

function protectBoundary(env: Environment, arn: string): Fix | null {
  const boundary = env.principals.get(arn)?.boundary;
  if (!boundary || env.managedPolicies.get(boundary)?.awsManaged !== false) return null;
  const bounded = [...env.principals.values()].filter((p) => p.boundary === boundary).map((p) => p.arn);
  return fix(
    `Make ${nameOf(env, boundary)} protect itself`, 'A Deny inside the boundary stops the identities it applies to from removing or replacing it.',
    [{ op: 'deny', policy: boundary, sid: 'KeepThisBoundary', actions: ['iam:DeleteUserPermissionsBoundary', 'iam:PutUserPermissionsBoundary', 'iam:DeleteRolePermissionsBoundary', 'iam:PutRolePermissionsBoundary'] }],
    0.6, false, bounded,
  );
}

function rightSize(env: Environment, arn: string): Fix | null {
  const p = env.principals.get(arn);
  if (!p || p.serviceLinked || !synthesize(env, p)) return null;
  const usage = env.usage.get(arn);
  const used = Object.keys(usage?.actions ?? {}).length;
  const open = usage?.uncertain.length ? ` Permissions for ${list(usage.uncertain)} stay as they are, because AWS does not record their use in full.` : '';
  return fix(
    open ? `Right-size ${nameOf(env, arn)} to what it uses` : `Right-size ${nameOf(env, arn)} to the ${used} actions it uses`,
    `The new policy is generated from recorded activity and never allows more than the current one.${open}`,
    [{ op: 'right-size', principal: arn }], 1.6, false, [arn],
  );
}

function untrust(env: Environment, role: string, principals: string[]): Fix {
  const edit: Edit = { op: 'untrust', policy: `${role}|trust`, principals };
  const next = applyEdits(env, [edit]);
  const who = principals.includes('*') ? 'every AWS account' : list(principals);
  const usable = asArray(next.principals.get(role)?.trust?.document.Statement).some((s) => s.Effect === 'Allow');
  const title = !next.principals.has(role) ? `Delete ${nameOf(env, role)}, which nobody but ${who} may assume`
    : `Stop ${nameOf(env, role)} from trusting ${who}${usable ? '' : ', which leaves nobody who may assume it'}`;
  return fix(title, principals.includes('*') ? 'Anyone can open an AWS account.' : 'Nobody has recorded why this account is trusted.', [edit], 0.6, true, [role]);
}

/**
 * Ways to take one permission of a step away: from the policies that grant it, or from a trust or resource policy that
 * names the identity. Where both do, either of them is enough for the attacker, so both have to change.
 */
function cuts(env: Environment, check: Decision): (Fix | null)[] {
  const { subject } = check.query;
  if (subject.type !== 'principal') return [];
  const { arn } = subject.state.principal;
  const identity = combine(check.grants.filter((g) => g.layer === 'identity').map((g) => narrow(env, check.action, g.statement.policy.id, check.resource)));
  const direct = combine(check.grants.filter((g) => g.layer === 'resource' && names(g.statement.raw.Principal, arn)).map((g) => {
    const { id, owner = '' } = g.statement.policy;
    const who = nameOf(env, arn);
    return fix(id.endsWith('|trust') ? `Stop ${nameOf(env, owner)} from trusting ${who}` : `Remove ${who} from the policy of ${nameOf(env, owner)}`, `The policy names ${who}, which can be taken over.`, [{ op: 'untrust', policy: id, principals: [arn] }], 1, true, [arn]);
  }));
  return [identity, direct, identity && direct && combine([identity, direct])];
}

const names = (principal: PrincipalElement | undefined, arn: string): boolean => typeof principal === 'object' && asArray(principal['AWS']).includes(arn);

/** One fix out of several that are only useful together. Null when one of them is not possible. */
function combine(parts: (Fix | null)[]): Fix | null {
  const all = [...new Map(parts.flatMap((f) => (f ? [[f.id, f] as const] : []))).values()];
  const [first] = all;
  if (!first || parts.includes(null)) return null;
  if (all.length === 1) return first;
  return fix(
    [first.title, ...all.slice(1).map((f) => f.title[0]?.toLowerCase() + f.title.slice(1))].join(', and '), [...new Set(all.map((f) => f.rationale))].join(' '),
    all.flatMap((f) => f.edits), Math.max(...all.map((f) => f.effort)) + 0.2 * (all.length - 1), all.some((f) => f.unverified), [...new Set(all.flatMap((f) => f.affects))],
  );
}

/** Removes an action from a policy or limits it to the resources it was used on. */
function narrow(env: Environment, action: string, policy: string, target: string | null): Fix | null {
  const document = editable(env, policy);
  if (!document) return null;
  const holders = holdersOf(env, policy);
  const name = policyName(env, policy);
  const id = findAction(action)?.id ?? action;
  const records = holders.map((h) => env.usage.get(h.arn));
  const lower = action.toLowerCase();
  const recorded = records.length > 0 && records.every((r) => r !== undefined);
  const uncertain = records.some((r) => r && isUncertain(r, lower));
  const known = recorded && !uncertain;
  const uses = records.flatMap((r) => Object.keys(r?.actions ?? {}).filter((a) => a.toLowerCase() === lower).map((a) => r?.resources[a] ?? null));
  const affects = holders.map((h) => h.arn);

  const hit = (a: string): boolean => covers(parsePattern(a.toLowerCase(), 'text'), literalPattern(lower));
  const statements = asArray(document.Statement).filter((s) => s.Effect === 'Allow' && (s.NotAction === undefined ? asArray(s.Action).some(hit) : !asArray(s.NotAction).some(hit)));
  const wildcards = [...new Set(statements.flatMap((s) => asArray(s.Action)).filter((a) => a.toLowerCase() !== lower && hit(a)))];
  // A wildcard can only be spelled out when it is known which of its actions are needed. Whatever may be in use stays.
  const needed = [...new Set(records.flatMap((r) => [...Object.keys(r?.actions ?? {}), ...(r?.uncertain ?? [])]))].filter((a) => a.toLowerCase() !== lower && wildcards.some((w) => overlap(w, a) !== null)).sort();
  const restrict = (resources: string[] | null, title: string, rationale: string, unverified: boolean): Fix => {
    const edits = (keep: string[] | null): Edit[] => [{ op: 'restrict', policy, action: id, resources, keep }];
    const spelled = recorded && wildcards.length > 0 && fits(env, edits(needed));
    return fix(spelled ? `${title}, and limit the rest of ${list(wildcards)} to what is in use` : title, rationale, edits(spelled ? needed : null), 1, unverified, affects);
  };

  const scoped = uses.every((r) => r !== null) ? [...new Set(uses.flatMap((r) => (r ?? []).map((x) => objectLevel(env, id, x))))].filter((r) => statements.some((s) => grants(s, r))) : [];
  if (known && uses.length && scoped.length && !(target && scoped.includes(target))) {
    const allowed = [...new Set(statements.flatMap((s) => (s.NotResource === undefined ? asArray(s.Resource) : [`everything except ${list(asArray(s.NotResource))}`])))];
    return restrict(
      scoped, `Limit ${id} in ${name} to the ${scoped.length === 1 ? `one resource it is used on (${nameOf(env, (scoped[0] as string).replace(/\/\*$/, ''))})` : `${scoped.length} resources it is used on`}`,
      `Recorded activity shows ${scoped.length === 1 ? 'a single resource' : 'only these resources'}, while the policy allows ${list(allowed)}.`, false,
    );
  }
  return restrict(
    null, `Remove ${id} from ${name}`,
    uses.length ? 'It has been used. Unless another policy grants it too, that work has to move elsewhere.' : known ? 'It has not been used during the tracking period.' : uncertain ? 'AWS does not record the use of this permission. Confirm with its owner first.' : 'There is no usage data for this identity. Confirm with its owner first.', !known,
  );
}

/** The document of an identity policy, or null when it is not up to its owner: AWS writes some policies itself. */
function editable(env: Environment, policy: string): PolicyDocument | null {
  const managed = env.managedPolicies.get(policy);
  if (managed) return managed.awsManaged ? null : (defaultDocument(managed) ?? null);
  const owner = policy.slice(0, policy.lastIndexOf('|'));
  return (env.principals.get(owner) ?? env.groups.get(owner))?.inline.find((p) => p.ref.id === policy)?.document ?? null;
}

function holdersOf(env: Environment, policy: string): Principal[] {
  const split = policy.lastIndexOf('|');
  const owner = split < 0 ? null : policy.slice(0, split);
  return [...env.principals.values()].filter((p) =>
    owner ? p.arn === owner || p.groups.includes(owner) : p.attached.includes(policy) || p.boundary === policy || p.groups.some((g) => env.groups.get(g)?.attached.includes(policy)),
  );
}

function policyName(env: Environment, policy: string): string {
  const managed = env.managedPolicies.get(policy);
  if (managed) return managed.name;
  const split = policy.lastIndexOf('|');
  return `${policy.slice(split + 1)} (${nameOf(env, policy.slice(0, split))})`;
}
