import { expandAction, findAction } from '../catalog/catalog.ts';
import { ANY_ACCOUNT } from '../findings/outsiders.ts';
import { cloneEnvironment } from '../model/ingest.ts';
import { same } from '../model/same.ts';
import type { AttachedPolicy, Environment, Principal } from '../model/types.ts';
import { accountOf, parseArn } from '../policy/arn.ts';
import { Authorizer, type Subject } from '../policy/authorizer.ts';
import { asArray, type PolicyDocument, type RawStatement } from '../policy/document.ts';
import { covers, literalPattern, parsePattern } from '../policy/pattern.ts';
import { uniqueSids } from './limits.ts';
import { grants, overlap, synthesize, widest } from './synthesize.ts';

/** Only the owner can agree on the real value with the vendor. The commands refuse to run without it. */
export const EXTERNAL_ID_PLACEHOLDER = 'REPLACE-WITH-A-UNIQUE-VALUE';

/**
 * Fixes are described by what they do, not by the resulting document. Two fixes may touch the same policy,
 * and an edit is always applied to whatever the policy looks like at that point.
 *
 * Only Allow statements are changed or removed. A Deny always stays, so that no edit can open anything.
 */
export type Edit =
  /** Take an action away, or limit it to the given resources. `keep` lists the action patterns that a wildcard is replaced with. */
  | { op: 'restrict'; policy: string; action: string; resources: string[] | null; keep: string[] | null }
  | { op: 'deny'; policy: string; sid: string; actions: string[] }
  /** Replace all identity policies of a principal with one built from what it used. */
  | { op: 'right-size'; principal: string }
  | { op: 'delete-principal'; principal: string }
  | { op: 'delete-access-keys'; user: string }
  | { op: 'require-mfa'; user: string }
  | { op: 'delete-policy-versions'; policy: string }
  /** `repo:org*` → `repo:org/*` */
  | { op: 'pin-federated-subject'; role: string }
  /** Only where these accounts are let in without one. */
  | { op: 'require-external-id'; role: string; accounts: string[] }
  /** Accounts by ID, or identities by ARN. `*` stands for everybody. */
  | { op: 'untrust'; policy: string; principals: string[] }
  | { op: 'block-public-access'; resource: string }
  /** Used by the what-if editor. */
  | { op: 'set-document'; policy: string; document: PolicyDocument | null }
  | { op: 'attach'; principal: string; policy: string }
  | { op: 'detach'; principal: string; policy: string }
  | { op: 'set-boundary'; principal: string; boundary: string | null };

/** Applies edits in order to a copy of the environment. */
export function applyEdits(env: Environment, edits: readonly Edit[]): Environment {
  const next = cloneEnvironment(env);
  for (const edit of edits) applyEdit(next, edit);
  return next;
}

function applyEdit(env: Environment, edit: Edit): void {
  switch (edit.op) {
    case 'restrict':
      return updateDocument(env, edit.policy, (d) => restrict(d, edit.action, edit.resources, edit.keep));
    case 'deny':
      return updateDocument(env, edit.policy, (d) => {
        const statements = asArray(d.Statement);
        const existing = statements.find((s) => s.Sid === edit.sid && s.Effect === 'Deny');
        const deny: RawStatement = { Sid: edit.sid, Effect: 'Deny', Action: [...new Set([...asArray(existing?.Action), ...edit.actions])], Resource: '*' };
        return { ...d, Statement: uniqueSids([...statements.filter((s) => s !== existing), deny]) };
      });
    case 'right-size': {
      const p = env.principals.get(edit.principal);
      const document = p && synthesize(env, p);
      if (!p || !document) return;
      const name = 'least-privilege';
      env.principals.set(p.arn, { ...p, attached: [], groups: [], inline: [{ ref: { id: `${p.arn}|${name}`, name, kind: 'identity', owner: p.arn }, document }] });
      return;
    }
    case 'delete-principal':
      env.principals.delete(edit.principal);
      return;
    case 'delete-access-keys':
      return updatePrincipal(env, edit.user, (p) => ({ ...p, credentials: p.credentials && { ...p.credentials, accessKeys: [] } }));
    case 'require-mfa':
      return updatePrincipal(env, edit.user, (p) => ({ ...p, credentials: p.credentials && { ...p.credentials, mfa: true } }));
    case 'delete-policy-versions': {
      const policy = env.managedPolicies.get(edit.policy);
      if (policy) env.managedPolicies.set(policy.arn, { ...policy, versions: policy.versions.filter((v) => v.id === policy.defaultVersionId) });
      return;
    }
    case 'pin-federated-subject':
      return updateDocument(env, `${edit.role}|trust`, (d) => mapStatements(d, (s) => ({ ...s, ...(s.Condition ? { Condition: pinSubjects(s.Condition) } : {}) })));
    case 'require-external-id':
      return updateDocument(env, `${edit.role}|trust`, (d) => ({ ...d, Statement: uniqueSids(asArray(d.Statement).flatMap((s) => withExternalId(s, edit.accounts))) }));
    case 'untrust':
      return withdraw(env, edit.policy, edit.principals);
    case 'block-public-access': {
      withdraw(env, `${edit.resource}|policy`, ['*']);
      const r = env.resources.get(edit.resource);
      if (r) env.resources.set(r.arn, { ...r, blockPublicAccess: true });
      return;
    }
    case 'set-document':
      return updateDocument(env, edit.policy, () => edit.document);
    case 'attach':
      return updatePrincipal(env, edit.principal, (p) => (p.attached.includes(edit.policy) ? p : { ...p, attached: [...p.attached, edit.policy] }));
    case 'detach':
      return updatePrincipal(env, edit.principal, (p) => ({ ...p, attached: p.attached.filter((a) => a !== edit.policy) }));
    case 'set-boundary':
      return updatePrincipal(env, edit.principal, (p) => ({ ...p, boundary: edit.boundary }));
  }
}

function updatePrincipal(env: Environment, arn: string, update: (p: Principal) => Principal): void {
  const p = env.principals.get(arn);
  if (p) env.principals.set(arn, update(p));
}

/**
 * Policy ids: the ARN of a managed policy, `<owner>|<name>` for an inline policy, `<role>|trust`,
 * `<resource>|policy`, or the id of an SCP or RCP. Setting a document to null, or leaving no statements, removes it.
 * A role cannot be without a trust policy, so it goes too. Neither can a KMS key, but that is not worth losing data for.
 */
export function updateDocument(env: Environment, id: string, update: (document: PolicyDocument) => PolicyDocument | null): void {
  const run = (document: PolicyDocument): PolicyDocument | null => {
    const next = update(document);
    return next && asArray(next.Statement).length > 0 ? next : null;
  };
  const managed = env.managedPolicies.get(id);
  if (managed) {
    const current = managed.versions.find((v) => v.id === managed.defaultVersionId);
    if (!current || managed.awsManaged) return;
    const next = run(current.document);
    if (next && same(next, current.document)) return;
    if (next) {
      // The other versions go. Otherwise whoever may switch versions could bring the old document back.
      const version = `v${Math.max(0, ...managed.versions.map((v) => Number(v.id.slice(1)) || 0)) + 1}`;
      env.managedPolicies.set(id, { ...managed, defaultVersionId: version, versions: [{ id: version, document: next }] });
      return;
    }
    // IAM does not accept a policy without statements, so it is detached instead. Where it is a boundary it stays:
    // taking a boundary away would give its holders more than they have now.
    for (const p of [...env.principals.values()]) if (p.attached.includes(id)) env.principals.set(p.arn, { ...p, attached: p.attached.filter((a) => a !== id) });
    for (const g of [...env.groups.values()]) if (g.attached.includes(id)) env.groups.set(g.arn, { ...g, attached: g.attached.filter((a) => a !== id) });
    return;
  }
  const split = id.lastIndexOf('|');
  if (split < 0) {
    const swap = (list: AttachedPolicy[]): AttachedPolicy[] => list.flatMap((p) => {
      if (p.ref.id !== id) return [p];
      const document = run(p.document);
      return document ? [{ ...p, document }] : [];
    });
    for (const a of [...env.accounts.values()]) {
      env.accounts.set(a.id, { ...a, scps: a.scps.map((l) => ({ ...l, policies: swap(l.policies) })), rcps: a.rcps.map((l) => ({ ...l, policies: swap(l.policies) })) });
    }
    return;
  }
  const owner = id.slice(0, split);
  const name = id.slice(split + 1);
  const principal = env.principals.get(owner);
  const inline = (list: AttachedPolicy[]): AttachedPolicy[] => {
    const found = list.find((p) => p.ref.id === id);
    const next = run(found?.document ?? { Version: '2012-10-17', Statement: [] });
    const rest = found ? list : [...list, { ref: { id, name, kind: 'identity' as const, owner }, document: { Version: '2012-10-17', Statement: [] } }];
    return rest.flatMap((p) => (p.ref.id === id ? (next ? [{ ...p, document: next }] : []) : [p]));
  };
  if (principal && name === 'trust') {
    const next = principal.trust && run(principal.trust.document);
    if (principal.trust && next) env.principals.set(owner, { ...principal, trust: { ...principal.trust, document: next } });
    else env.principals.delete(owner);
  } else if (principal) {
    env.principals.set(owner, { ...principal, inline: inline(principal.inline) });
  } else {
    const group = env.groups.get(owner);
    if (group) env.groups.set(owner, { ...group, inline: inline(group.inline) });
    const resource = env.resources.get(owner);
    if (resource) {
      const next = run(resource.policy?.document ?? { Version: '2012-10-17', Statement: [] });
      if (!next && resource.type === 'kms:key') return;
      const ref = resource.policy?.ref ?? { id, name: `${resource.name} policy`, kind: 'resource' as const, owner };
      env.resources.set(owner, { ...resource, policy: next ? { ref, document: next } : null });
    }
  }
}

const mapStatements = (d: PolicyDocument, f: (s: RawStatement) => RawStatement): PolicyDocument => ({ ...d, Statement: asArray(d.Statement).map(f) });
const canonical = (action: string): string => findAction(action)?.id ?? action;
const single = <T>(list: T[]): T | T[] => (list.length === 1 ? (list[0] as T) : list);

/** Removes an action from every Allow statement, or limits it to some resources. */
function restrict(d: PolicyDocument, action: string, resources: string[] | null, keep: string[] | null): PolicyDocument {
  const lower = action.toLowerCase();
  const hit = (a: string): boolean => covers(parsePattern(a.toLowerCase(), 'text'), literalPattern(lower));
  const id = canonical(action);
  const statements: RawStatement[] = [];
  let needsDeny = false;
  for (const s of asArray(d.Statement)) {
    const applies = s.NotAction === undefined ? asArray(s.Action).some(hit) : !asArray(s.NotAction).some(hit);
    if (s.Effect !== 'Allow' || !applies) {
      statements.push(s);
      continue;
    }
    const left = asArray(s.Action).flatMap((a) => (a.toLowerCase() === lower ? [] : keep && hit(a) ? kept(a, keep) : [a]));
    // A wildcard that stays, or a NotAction, still includes the action. Only a Deny takes it out of there.
    const open = s.NotAction !== undefined || left.some(hit);
    if (open) needsDeny = true;
    if (s.NotAction !== undefined) statements.push(s);
    else if (left.length) statements.push({ ...s, Action: single([...new Set(left)]) });
    const scoped = (resources ?? []).filter((r) => grants(s, r)); // never more than the statement allowed before
    if (scoped.length && !open) {
      const { Sid, NotResource: _, ...rest } = s;
      statements.push({ ...(Sid ? { Sid: `${Sid}Scoped` } : {}), ...rest, Action: id, Resource: single(scoped) });
    }
  }
  if (needsDeny) {
    const deny: RawStatement = { Sid: `Restrict${id.replaceAll(/[^A-Za-z0-9]/g, '')}`, Effect: 'Deny', Action: id, ...(resources?.length ? { NotResource: single(resources) } : { Resource: '*' }) };
    if (!statements.some((s) => same(s, deny))) statements.push(deny);
  }
  return { ...d, Statement: uniqueSids(statements) };
}

/** The part of a wildcard that is needed. */
const kept = (wildcard: string, keep: readonly string[]): string[] => widest(keep.flatMap((k) => overlap(wildcard, k) ?? []).map(canonical));

function pinSubjects(condition: NonNullable<RawStatement['Condition']>): NonNullable<RawStatement['Condition']> {
  // The owner is only known when it is written out before the wildcard. Names do not end in a hyphen.
  const pin = (value: string): string => value.replace(/^((?:repo|project_path):[^/:*?]*[^/:*?-])\*/, '$1/*').replace(/^(organization:[^:*?]*[^:*?-])\*/, '$1:*');
  return Object.fromEntries(
    Object.entries(condition).map(([operator, block]) => [
      operator,
      Object.fromEntries(Object.entries(block).map(([key, value]) => [key, key.toLowerCase().endsWith(':sub') ? single(asArray(value).map((v) => pin(String(v)))) : value])),
    ]),
  );
}

/** Separates the AWS principals that match from everybody else a statement names. A half with nobody in it is null. */
function splitPrincipals(s: RawStatement, test: (aws: string) => boolean): { named: RawStatement | null; others: RawStatement | null } {
  if (s.Principal === undefined || s.Principal === '*') return test('*') ? { named: s, others: null } : { named: null, others: s }; // NotPrincipal means everybody else
  const aws = asArray(s.Principal['AWS']);
  const named = aws.filter(test);
  if (!named.length) return { named: null, others: s };
  const { AWS: _, ...rest } = s.Principal;
  const others = { ...(named.length < aws.length ? { AWS: single(aws.filter((v) => !test(v))) } : {}), ...rest };
  return { named: { ...s, Principal: { AWS: single(named) } }, others: Object.keys(others).length ? { ...s, Principal: others } : null };
}

/** An account can be named by its ID, by the ARN of its root, or by any identity in it. */
const belongsTo = (principals: readonly string[]) => (aws: string): boolean => principals.includes(aws) || principals.includes(accountOf(aws));

function withExternalId(s: RawStatement, accounts: readonly string[]): RawStatement[] {
  const asks = Object.entries(s.Condition ?? {}).some(([operator, block]) => /^(ForAnyValue:)?String(Equals|Like)$/i.test(operator) && Object.keys(block).some((k) => k.toLowerCase() === 'sts:externalid'));
  if (s.Effect !== 'Allow' || asks) return [s];
  const { named, others } = splitPrincipals(s, belongsTo(accounts));
  if (!named) return [s];
  const asking = { ...named, Condition: { ...s.Condition, StringEquals: { ...s.Condition?.['StringEquals'], 'sts:ExternalId': EXTERNAL_ID_PLACEHOLDER } } };
  return others ? [others, asking] : [asking];
}

/**
 * Takes principals out of the Allow statements of a policy that lives on a role or a resource. A statement for
 * everybody goes only when it lets one of them in. One that asks for the organization or a network stays.
 */
function withdraw(env: Environment, policy: string, principals: readonly string[]): void {
  const named = belongsTo(principals.filter((p) => p !== '*'));
  updateDocument(env, policy, (d) => ({
    ...d,
    Statement: asArray(d.Statement).flatMap((s) => (s.Effect === 'Allow' ? (splitPrincipals(s, (v) => (v === '*' ? admits(env, policy, d, s, principals) : named(v))).others ?? []) : [s])),
  }));
}

/** Asks the evaluator whether a statement lets an outsider in, with this statement as the only Allow. */
function admits(env: Environment, policy: string, d: PolicyDocument, s: RawStatement, principals: readonly string[]): boolean {
  const alone = cloneEnvironment(env);
  updateDocument(alone, policy, () => ({ ...d, Statement: [s, ...asArray(d.Statement).filter((x) => x.Effect === 'Deny')] }));
  const auth = new Authorizer(alone);
  const owner = policy.slice(0, policy.lastIndexOf('|'));
  const trust = env.principals.has(owner);
  const service = trust ? 'sts' : (parseArn(owner)?.service ?? '');
  const excluded = asArray(s.NotAction).map((a) => parsePattern(a.toLowerCase(), 'text'));
  const action = trust ? 'sts:AssumeRole' : [
    ...asArray(s.Action).filter((a) => a !== '*').flatMap((a) => expandAction(a)),
    ...expandAction(`${service}:*`).filter((a) => !excluded.some((e) => covers(e, literalPattern(a.lower)))),
  ][0]?.id;
  if (!action) return false;
  const outsiders = principals.flatMap((p): Subject[] => (p === '*' ? [{ type: 'anonymous' }, { type: 'external', accountId: ANY_ACCOUNT }] : /^\d{12}$/.test(p) ? [{ type: 'external', accountId: p }] : []));
  return outsiders.some((subject) => [owner, `${owner}/object`, ...asArray(s.Resource).filter((r) => r !== '*')].some((resource) => {
    const { verdict, requirements } = auth.decide({ subject, action, resource });
    return verdict !== 'deny' && (trust || requirements.every((r) => r.control === 'caller'));
  }));
}
