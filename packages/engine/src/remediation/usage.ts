import type { AttackEngine } from '../attack/engine.ts';
import { expandAction } from '../catalog/catalog.ts';
import type { Environment, Principal, Usage } from '../model/types.ts';
import { concreteArn } from '../policy/arn.ts';
import { baseState, type Decision } from '../policy/authorizer.ts';
import { asArray } from '../policy/document.ts';
import { parsePattern } from '../policy/pattern.ts';
import { IDLE_DAYS } from './fixes.ts';
import { objectLevel } from './synthesize.ts';

/** Something an identity did during the tracking period that a change would no longer allow. */
export interface BrokenUse {
  principal: string;
  /** An action, a pattern such as `s3:*`, or `access key`. */
  action: string;
  resource: string | null;
  /** Empty when AWS does not record the use. */
  lastUsed: string;
  /** False when the permission is lost, and the record leaves open whether it was used, or where. */
  certain: boolean;
}

/** From this many on, lost permissions are reported as the pattern they belong to. */
const MANY = 5;

/**
 * Replays recorded activity against the changed environment. Where the resource is known, the exact request is
 * decided in both. Otherwise the resources that the policies name stand in for it.
 */
export function brokenUses(before: AttackEngine, after: AttackEngine, principals?: ReadonlySet<string>): BrokenUse[] {
  const result: BrokenUse[] = [];
  const context = contextChanges(before.env, after.env);
  for (const [arn, old] of before.env.principals) {
    if (principals && !principals.has(arn)) continue;
    const now = after.env.principals.get(arn);
    const usage = before.env.usage.get(arn) ?? { actions: {}, resources: {}, uncertain: [] };
    if (now === old && !context(old, usage)) continue;
    result.push(...credentialsInUse(before.env, old, now));

    const replay = (action: string): { lost: string[]; gone: boolean } => {
      const was = where(before, old, action);
      const lost = was.filter((r) => !permits(before, old, after, now, action, r));
      return { lost, gone: lost.length > 0 && (!now || where(after, now, action).length === 0) };
    };
    for (const [action, lastUsed] of Object.entries(usage.actions)) {
      const known = (usage.resources[action] ?? []).filter((r) => permits(before, old, before, old, action, request(before.env, action, r)));
      for (const r of known) if (!permits(before, old, after, now, action, request(after.env, action, r))) result.push({ principal: arn, action, resource: r, lastUsed, certain: true });
      if (known.length) continue;
      const { lost, gone } = replay(action);
      if (lost.length) result.push({ principal: arn, action, resource: null, lastUsed, certain: gone });
    }
    for (const pattern of usage.uncertain) {
      const lost = expandAction(pattern).filter((a) => !Object.keys(usage.actions).some((used) => used.toLowerCase() === a.lower) && replay(a.id).lost.length > 0);
      for (const action of lost.length > MANY ? [pattern] : lost.map((a) => a.id)) result.push({ principal: arn, action, resource: null, lastUsed: '', certain: false });
    }
  }
  return result;
}

/** Keys that stop working, and roles without other records that are gone although somebody used them. */
function credentialsInUse(env: Environment, old: Principal, now: Principal | undefined): BrokenUse[] {
  const recent = (iso: string | null | undefined): iso is string => !!iso && Date.parse(env.asOf) - Date.parse(iso) <= IDLE_DAYS * 86_400_000;
  const gone = !now || (now.credentials !== null && !now.credentials.accessKeys.some((k) => k.active));
  const keys = gone ? (old.credentials?.accessKeys ?? []).filter((k) => k.active && recent(k.lastUsedAt)) : [];
  const result = keys.map((k): BrokenUse => ({ principal: old.arn, action: 'access key', resource: null, lastUsed: k.lastUsedAt as string, certain: true }));
  if (!now && old.kind === 'role' && recent(old.lastUsedAt) && !env.usage.has(old.arn)) result.push({ principal: old.arn, action: 'sts:AssumeRole', resource: old.arn, lastUsed: old.lastUsedAt, certain: true });
  return result;
}

const decide = (engine: AttackEngine, p: Principal, action: string, resource: string): Decision => engine.auth.decide({ subject: { type: 'principal', state: baseState(p) }, action, resource });
const secrets = (d: Decision): number => d.requirements.filter((r) => r.control === 'secret').length;

/** Whether a request still works. One that now takes a secret, such as an external ID, does not: the caller has never sent it. */
function permits(before: AttackEngine, old: Principal, after: AttackEngine, now: Principal | undefined, action: string, resource: string): boolean {
  if (!now) return false;
  const d = decide(after, now, action, resource);
  return d.verdict !== 'deny' && (secrets(d) === 0 || secrets(d) <= secrets(decide(before, old, action, resource)));
}

/** One concrete resource for every place in which the policies of an identity allow an action. */
function where(engine: AttackEngine, p: Principal, action: string): string[] {
  const { env, auth } = engine;
  const named = auth.identityPolicies(baseState(p)).flatMap((x) => x.forAction(action.toLowerCase())).flatMap(({ effect, raw }) =>
    // A Deny with NotResource leaves exactly those resources open.
    effect === 'Deny' ? asArray(raw.NotResource) : raw.NotResource === undefined ? asArray(raw.Resource) : ['*']);
  const own = (r: string): string => r.replaceAll(/\$\{aws:username\}/gi, p.name).replaceAll(/\$\{aws:PrincipalTag\/([^}]+)\}/gi, (_, tag: string) => p.tags[tag] ?? '');
  const concrete = named.map((r) => concreteArn(parsePattern(own(r), 'arn'), env.region, p.accountId, 'cloudgraph'));
  return [...new Set(concrete)].filter((r) => decide(engine, p, action, r).verdict !== 'deny');
}

const request = (env: Environment, action: string, arn: string): string => objectLevel(env, action, arn).replace(/\*$/, 'object');

/** Tells whether anything besides the identity itself that decides about its requests has changed. Clones share the objects they did not change. */
function contextChanges(a: Environment, b: Environment): (p: Principal, usage: Usage) => boolean {
  const differ = <T>(x: Map<string, T>, y: Map<string, T>): string[] => [...x.keys()].filter((k) => x.get(k) !== y.get(k));
  const policies = new Set([...differ(a.managedPolicies, b.managedPolicies), ...differ(a.groups, b.groups)]);
  const targets = [...differ(a.resources, b.resources), ...differ(a.principals, b.principals)];
  const accounts = differ(a.accounts, b.accounts).length > 0;
  return (p, usage) =>
    accounts ||
    [...p.attached, ...p.groups, ...p.groups.flatMap((g) => a.groups.get(g)?.attached ?? []), p.boundary ?? ''].some((id) => policies.has(id)) ||
    (targets.length > 0 && Object.values(usage.resources).flat().some((r) => targets.some((t) => r.startsWith(t)))); // an object belongs to its bucket
}
