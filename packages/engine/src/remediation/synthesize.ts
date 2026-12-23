import { expandAction, findAction } from '../catalog/catalog.ts';
import type { Environment, Principal } from '../model/types.ts';
import { isUncertain } from '../model/usage.ts';
import { Authorizer, baseState } from '../policy/authorizer.ts';
import { asArray, type PolicyDocument, type RawStatement } from '../policy/document.ts';
import { covers, intersect, literalPattern, parsePattern, patternToString } from '../policy/pattern.ts';
import { DATA_ACCESS } from '../attack/techniques.ts';
import { same } from '../model/same.ts';
import { inlineFits, uniqueSids } from './limits.ts';

/**
 * Writes the smallest policy that covers what an identity did.
 *
 * Actions come from last-accessed data. Resources come from observed use where it exists. Otherwise the resources
 * of the statements that grant the action today are kept, so the new policy never allows more than the old one.
 * Returns null without usage data: guessing would be worse than leaving the policy alone. Also returns null when the
 * result is longer than IAM accepts, even after actions have been summed up as `ec2:Describe*` or `ec2:*`.
 */
export function synthesize(env: Environment, principal: Principal): PolicyDocument | null {
  const usage = env.usage.get(principal.arn);
  if (!usage || (Object.keys(usage.actions).length === 0 && usage.uncertain.length === 0)) return null;
  const policies = new Authorizer(env).identityPolicies(baseState(principal));
  // Before version 2012-10-17 a variable is literal text. Copied into a new policy it would start to match something.
  if (policies.some((p) => p.document.Version !== '2012-10-17' && JSON.stringify(p.document).includes('${'))) return null;

  interface Group { actions: string[]; element: 'Resource' | 'NotResource'; resources: string[]; condition: RawStatement['Condition']; from: Set<RawStatement> }
  const groups = new Map<string, Group>();
  /** Without observed resources, those of the statement are kept. */
  const add = (action: string, from: RawStatement, observed?: string[]): void => {
    const element = observed || from.NotResource === undefined ? 'Resource' : 'NotResource';
    const resources = [...new Set(observed ?? asArray(from[element]))].sort();
    const key = JSON.stringify([element, resources, from.Condition ?? null]);
    const group = groups.get(key) ?? { actions: [], element, resources, condition: from.Condition, from: new Set() };
    group.actions.push(action);
    group.from.add(from);
    groups.set(key, group);
  };

  // Where the record is incomplete, what is granted today stays.
  const kept = (raw: RawStatement, uncertain: string): string[] => {
    if (raw.NotAction === undefined) return asArray(raw.Action).flatMap((a) => overlap(a, uncertain) ?? []);
    if (asArray(raw.NotAction).every((a) => overlap(a, uncertain) === null)) return [uncertain];
    const excluded = asArray(raw.NotAction).map((a) => parsePattern(a.toLowerCase(), 'text'));
    return expandAction(uncertain).filter((a) => !excluded.some((e) => covers(e, literalPattern(a.lower)))).map((a) => a.id);
  };
  for (const uncertain of usage.uncertain) {
    for (const { raw } of policies.flatMap((p) => p.statements).filter((s) => s.effect === 'Allow')) {
      for (const action of kept(raw, uncertain)) add(action, raw);
    }
  }

  for (const name of Object.keys(usage.actions).filter((a) => !isUncertain(usage, a)).sort()) {
    const action = findAction(name)?.id ?? name;
    const lower = action.toLowerCase();
    const allows = policies.flatMap((p) => p.forAction(lower)).filter((s) => s.effect === 'Allow');
    if (!allows.length) continue; // no longer granted, or granted by a resource policy
    const observed = findAction(name)?.resourceLevel === false ? [] : (usage.resources[name] ?? []).map((r) => objectLevel(env, action, r));
    // Each observed resource stays with a statement that covers it, together with that statement's conditions.
    const scoped = allows.map((s) => ({ s, resources: observed.filter((r) => grants(s.raw, r)) })).filter((x) => x.resources.length > 0);
    if (scoped.length) for (const { s, resources } of scoped) add(action, s.raw, resources);
    else for (const { raw } of allows) add(action, raw);
  }
  if (groups.size === 0) return null;

  // Several policies often carry the same Deny. One is enough.
  const denies = policies.flatMap((p) => p.statements).filter((s) => s.effect === 'Deny').map((s) => s.raw).filter((s, i, all) => all.findIndex((x) => same(x, s)) === i);
  for (const broader of BROADER) {
    const statements = [...groups.values()].map(({ actions, element, resources, condition, from }): RawStatement => {
      // Only as broad as a statement that allows it today on the same resources.
      const allowed = (pattern: string): boolean => [...from].some((s) => asArray(s.Action).some((a) => overlap(a, pattern) === pattern));
      const list = widest(actions.map((a) => (allowed(broader(a)) ? broader(a) : a)));
      return { Sid: sidFor(list), Effect: 'Allow', Action: list.length === 1 ? (list[0] as string) : list, [element]: resources.length === 1 ? (resources[0] as string) : resources, ...(condition ? { Condition: condition } : {}) };
    });
    const document: PolicyDocument = { Version: '2012-10-17', Statement: uniqueSids([...statements, ...denies]) };
    if (inlineFits(principal.kind, [{ document }])) return document;
  }
  return null;
}

/** Tried in this order until the policy is short enough. */
const BROADER: ((action: string) => string)[] = [
  (a) => a,
  (a) => a.replace(/^([^:]+:[A-Z][a-z]+).*$/, '$1*'),
  (a) => a.replace(/:.*$/, ':*'),
];

/** Leaves out whatever another pattern of the list covers. */
export function widest(actions: readonly string[]): string[] {
  const unique = [...new Set(actions)].sort();
  return unique.filter((a) => !unique.some((b) => b !== a && /[*?]/.test(b) && overlap(a, b) === a && !(overlap(b, a) === b && b > a)));
}

/** What two action patterns have in common, or null. */
export function overlap(a: string, b: string): string | null {
  const [x, y] = [parsePattern(a.toLowerCase(), 'text'), parsePattern(b.toLowerCase(), 'text')];
  if (covers(y, x)) return a;
  if (covers(x, y)) return b;
  const both = intersect(x, y);
  return both && patternToString(both);
}

/**
 * Whether a statement covers everything an ARN pattern stands for. The ARN is about to be written into a policy, where
 * wildcards have a meaning, so it is compared as a pattern: with NotResource it must not even touch an excluded one.
 * Policy variables count as "no", which errs on the strict side.
 */
export function grants(s: RawStatement, arn: string): boolean {
  const variable = (r: string): boolean => r.includes('${');
  if (variable(arn)) return false;
  const wanted = parsePattern(arn, 'arn');
  if (s.NotResource !== undefined) return asArray(s.NotResource).every((r) => !variable(r) && intersect(parsePattern(r, 'arn'), wanted) === null);
  return asArray(s.Resource).some((r) => !variable(r) && covers(parsePattern(r, 'arn'), wanted));
}

/** Usage is recorded per bucket, while object actions need an object ARN. */
export function objectLevel(env: Environment, action: string, arn: string): string {
  const type = env.resources.get(arn)?.type;
  return type === 's3:bucket' && action.includes('Object') ? (DATA_ACCESS[type]?.resource ?? '@').replace('@', arn) : arn;
}

function sidFor(actions: readonly string[]): string {
  const services = [...new Set(actions.map((a) => a.split(':')[0] as string))];
  return services.length > 2 ? 'UsedActions' : services.map((s) => (s[0] as string).toUpperCase() + s.slice(1).replaceAll(/[^a-z0-9]/gi, '')).join('And') || 'UsedActions';
}
