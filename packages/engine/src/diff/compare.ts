import { isSharedWithEveryone, type AttackEngine } from '../attack/engine.ts';
import { DATA_ACCESS } from '../attack/techniques.ts';
import type { Inspection } from '../findings/analyze.ts';
import { nameOf } from '../findings/names.ts';
import { grantedActions } from '../findings/privileges.ts';
import { SEVERITY_FLOOR, type Severity } from '../findings/risk.ts';
import type { Finding } from '../findings/types.ts';
import type { Principal, Resource, Sensitivity } from '../model/types.ts';
import { baseState } from '../policy/authorizer.ts';
import { changesBetween, type Change } from '../remediation/changes.ts';
import { levelOf, type RiskLevel } from '../remediation/plan.ts';
import { brokenUses, type BrokenUse } from '../remediation/usage.ts';

export type Access = 'none' | 'read' | 'write' | 'read and write';

export interface AccessChange {
  principal: string;
  principalName: string;
  resource: string;
  resourceName: string;
  before: Access;
  after: Access;
  /** For new access, how much it weighs: restricted data is high, confidential data medium. Null when access was only lost. */
  severity: Severity | null;
}

export interface ReachChange {
  /** Principal ARN or outsider id. */
  subject: string;
  name: string;
  goal: string;
  goalName: string;
  type: 'admin' | 'data';
  change: 'gained' | 'lost';
  /** Administrator access is critical, restricted data high, confidential data medium. */
  severity: Severity;
}

export interface Comparison {
  before: RiskLevel;
  after: RiskLevel;
  changes: Change[];
  findings: {
    fixed: Finding[];
    /** Findings with an outcome that did not exist before. */
    introduced: Finding[];
    /** The same identities reach the same goal, by another route. `before` tells how exposed the goal was to them. */
    rerouted: { finding: Finding; before: number }[];
    changed: { finding: Finding; before: number }[];
    unchanged: number;
  };
  /** Direct access to data stores, for every identity whose permissions changed. */
  access: AccessChange[];
  /** What attackers could reach before and cannot now, or the other way round. */
  reach: ReachChange[];
  permissions: { principal: string; name: string; before: number; after: number; added: string[]; removed: string[] }[];
  /** Recorded activity that would now be denied, and permissions that are gone and may have been in use. */
  broken: BrokenUse[];
  /** The most severe thing that is new: a finding, a goal within reach, direct access to data, or an old finding on a higher level. */
  worst: Severity | null;
  /** What each snapshot lacks. */
  warnings: { before: string[]; after: string[] };
  /** What the second snapshot lacks and the first one has. Whatever is missing cannot be told from something that was fixed. */
  incomplete: string[];
  /** `unclear` when nothing got worse, and the second snapshot is too incomplete to say more. */
  verdict: 'safer' | 'riskier' | 'mixed' | 'neutral' | 'unclear';
}

const DATA_SEVERITY: Record<Sensitivity, Severity> = { restricted: 'high', confidential: 'medium', internal: 'low', public: 'info' };

/** Compares two analyzed environments: what got better, what got worse and what would stop working. */
export function compare(before: Inspection, after: Inspection): Comparison {
  const findings = compareFindings(before, after);
  const reach = compareReach(before, after);
  const { access, permissions } = compareAccess(before, after);
  const incomplete = missingInput(before, after);
  const moved = [...findings.rerouted, ...findings.changed];
  const matters = (s: Severity | null): s is Severity => s !== null && SEVERITY_FLOOR[s] >= SEVERITY_FLOOR.medium;
  const gained = reach.filter((r) => r.change === 'gained');
  const added = [
    ...findings.introduced.map((f) => f.risk.severity),
    ...moved.filter((m) => m.before < SEVERITY_FLOOR[m.finding.risk.severity]).map((m) => m.finding.risk.severity),
    ...gained.map((r) => r.severity),
    ...access.map((a) => a.severity).filter(matters),
  ];
  const worse = added.length > 0 || moved.some((m) => m.finding.risk.score > m.before);
  const better = findings.fixed.length > 0 || reach.length > gained.length || moved.some((m) => m.finding.risk.score < m.before);
  return {
    before: levelOf(before.analysis),
    after: levelOf(after.analysis),
    changes: changesBetween(before.env, after.env),
    findings,
    access,
    reach,
    permissions,
    broken: brokenUses(before.engine, after.engine),
    worst: added.reduce<Severity | null>((a, b) => (a && SEVERITY_FLOOR[a] >= SEVERITY_FLOOR[b] ? a : b), null),
    warnings: { before: before.env.warnings, after: after.env.warnings },
    incomplete,
    verdict: worse && better ? 'mixed' : worse ? 'riskier' : incomplete.length ? 'unclear' : better ? 'safer' : 'neutral',
  };
}

function missingInput(before: Inspection, after: Inspection): string[] {
  const missing = after.env.warnings.filter((w) => !before.env.warnings.includes(w));
  for (const { id, name } of before.env.accounts.values()) {
    const label = name === id ? `Account ${id}` : `Account ${id} (${name})`;
    if (!after.env.accounts.has(id)) {
      missing.push(`${label} is missing.`);
      continue;
    }
    const both = [...before.env.principals.values()].filter((p) => p.accountId === id && after.env.principals.has(p.arn));
    const resources = (x: Inspection): number => [...x.env.resources.values()].filter((r) => r.accountId === id).length;
    if (both.some((p) => p.credentials && !after.env.principals.get(p.arn)?.credentials)) missing.push(`${label} has no credential report.`);
    if (both.some((p) => before.env.usage.has(p.arn) && !after.env.usage.has(p.arn))) missing.push(`${label} has less last-accessed data.`);
    if (resources(before) && !resources(after)) missing.push(`${label} has no resources.`);
  }
  return missing;
}

function compareFindings(before: Inspection, after: Inspection): Comparison['findings'] {
  const old = new Map(before.analysis.findings.map((f) => [f.id, f]));
  const now = new Map(after.analysis.findings.map((f) => [f.id, f]));
  /** For everything that could be reached, how exposed it was. */
  const reached = new Map<string, number>();
  for (const o of before.analysis.findings.flatMap(outcomes)) reached.set(o.id, Math.max(reached.get(o.id) ?? 0, o.score));
  const ownerOf = (arn: string): string => (before.env.resources.get(arn) ?? after.env.resources.get(arn))?.accountId ?? '';
  const adminNow = new Set(after.analysis.principals.filter((p) => p.reachesAdmin.includes(p.account)).map((p) => p.arn));
  /** The exposure before, or null when it is new. Reaching data in an account is no news for someone who used to be its administrator. */
  const previously = (outcome: string): number | null => {
    const [who, type, goal] = outcome.split(' ') as [string, string, string];
    if (type === 'data' && readsDirectly(before, who, goal)) return Infinity;
    return reached.get(outcome) ?? (type === 'data' ? reached.get(`${who} admin ${ownerOf(goal)}`) : undefined) ?? null;
  };
  const result: Comparison['findings'] = { fixed: [], introduced: [], rerouted: [], changed: [], unchanged: 0 };
  for (const f of old.values()) if (!now.has(f.id)) result.fixed.push(f);
  for (const f of now.values()) {
    const previous = old.get(f.id);
    if (previous) {
      if (previous.risk.score !== f.risk.score) result.changed.push({ finding: f, before: previous.risk.score });
      else result.unchanged++;
      continue;
    }
    const goals = outcomes(f).map((o) => ({ now: o.score, before: previously(o.id) }));
    if (!f.goal || goals.some((o) => o.before === null)) {
      result.introduced.push(f);
      continue;
    }
    // What counts is the one for whom it got easier. Without such a one, the finding is not worse than before.
    const easier = goals.flatMap((o) => (o.before !== null && o.now > o.before ? [o.before] : []));
    result.rerouted.push({ finding: f, before: easier.length ? Math.min(...easier) : Math.max(f.risk.score, ...goals.map((o) => o.before ?? 0).filter(Number.isFinite)) });
  }
  // A finding is not fixed when the same people still get to the same place.
  const still = new Set(result.rerouted.flatMap((r) => outcomes(r.finding)).map((o) => o.id));
  result.fixed = result.fixed.filter((f) => (f.goal ? !outcomes(f).every((o) => still.has(o.id)) : !(['privilege', 'combination', 'guardrail'].includes(f.category) && f.subjects.every((s) => adminNow.has(s)))));
  return result;
}

/** (who, what) pairs that a finding stands for. */
function outcomes(f: Finding): { id: string; score: number }[] {
  if (!f.goal) return [];
  const goals = f.goal.type === 'admin' ? [`admin ${f.goal.account}`] : f.goal.resources.map((r) => `data ${r}`);
  return f.entryPoints.flatMap((e) => goals.map((g) => ({ id: `${e.id} ${g}`, score: e.score })));
}

function compareReach(before: Inspection, after: Inspection): ReachChange[] {
  const collect = (x: Inspection): Map<string, Omit<ReachChange, 'change'>> => {
    const map = new Map<string, Omit<ReachChange, 'change'>>();
    const put = (subject: string, type: 'admin' | 'data', goal: string): void => {
      const severity = type === 'admin' ? 'critical' : DATA_SEVERITY[x.env.resources.get(goal)?.sensitivity ?? 'internal'];
      map.set(`${subject} ${type} ${goal}`, { severity, subject, name: nameOf(x.env, subject), goal, type, goalName: type === 'admin' ? (x.env.accounts.get(goal)?.name ?? goal) : nameOf(x.env, goal) });
    };
    for (const p of x.analysis.principals) {
      for (const a of p.reachesAdmin) put(p.arn, 'admin', a);
      for (const r of p.reachesData) put(p.arn, 'data', r);
    }
    for (const f of x.analysis.findings) {
      if (!f.goal) continue;
      for (const e of f.entryPoints) {
        if (!e.id.startsWith('external:')) continue;
        if (f.goal.type === 'admin') put(e.id, 'admin', f.goal.account);
        else for (const r of f.goal.resources) put(e.id, 'data', r);
      }
    }
    return map;
  };
  const ownerOf = (arn: string): string => (before.env.resources.get(arn) ?? after.env.resources.get(arn))?.accountId ?? '';
  const old = collect(before);
  const now = collect(after);
  // Administrators reach all data in their account, so data only counts where administrator access does not explain it.
  const implied = (map: Map<string, unknown>, r: Omit<ReachChange, 'change'>): boolean => r.type === 'data' && map.has(`${r.subject} admin ${ownerOf(r.goal)}`);
  // The same goes for data that needs no path, because the identity may simply read it.
  const direct = (x: Inspection, r: Omit<ReachChange, 'change'>): boolean => r.type === 'data' && readsDirectly(x, r.subject, r.goal);
  return [
    ...[...now].filter(([k, r]) => !old.has(k) && !implied(old, r) && !direct(before, r)).map(([, r]): ReachChange => ({ ...r, change: 'gained' })),
    ...[...old].filter(([k, r]) => !now.has(k) && !implied(now, r) && !direct(after, r)).map(([, r]): ReachChange => ({ ...r, change: 'lost' })),
  ];
}

/** Whether someone may read the data as they are, without taking over anything first. */
function readsDirectly(x: Inspection, who: string, resource: string): boolean {
  const target = x.env.resources.get(resource);
  if (!target) return false;
  if (isSharedWithEveryone(target)) return true;
  const principal = x.env.principals.get(who);
  return principal !== undefined && x.engine.readChecks({ type: 'principal', state: baseState(principal) }, target) !== null;
}

function compareAccess(before: Inspection, after: Inspection): Pick<Comparison, 'access' | 'permissions'> {
  const access: AccessChange[] = [];
  const permissions: Comparison['permissions'] = [];
  const arns = new Set([...before.env.principals.keys(), ...after.env.principals.keys()]);
  const resources = [...new Map([...after.env.resources, ...before.env.resources]).values()].filter((r) => DATA_ACCESS[r.type]);
  const resourceChanged = new Set(resources.filter((r) => before.env.resources.get(r.arn) !== after.env.resources.get(r.arn)).map((r) => r.arn));
  for (const arn of arns) {
    const old = before.env.principals.get(arn);
    const now = after.env.principals.get(arn);
    const touched = old !== now || policiesDiffer(before, after, old);
    if (touched) {
      const a = old ? grantedActions(before.engine, old) : new Set<never>();
      const b = now ? grantedActions(after.engine, now) : new Set<never>();
      const removed = [...a].filter((x) => !b.has(x as never)).map((x) => (x as { id: string }).id);
      const added = [...b].filter((x) => !a.has(x as never)).map((x) => (x as { id: string }).id);
      if (removed.length || added.length) permissions.push({ principal: arn, name: nameOf(old ? before.env : after.env, arn), before: a.size, after: b.size, added: added.sort().slice(0, 200), removed: removed.sort().slice(0, 200) });
    }
    for (const r of resources) {
      if (!touched && !resourceChanged.has(r.arn)) continue;
      const target = after.env.resources.get(r.arn);
      const was = before.env.resources.has(r.arn) ? levelFor(before.engine, old, r) : 'none';
      const is = target ? levelFor(after.engine, now, target) : 'none';
      // Approved administrators have access to new data as well, and that is intended.
      const gained = (['read', 'write'] as const).some((x) => is.includes(x) && !was.includes(x)) && !after.env.intent.authorizedAdmins.includes(arn);
      if (was !== is) access.push({ severity: gained ? DATA_SEVERITY[(target ?? r).sensitivity] : null, principal: arn, principalName: nameOf(old ? before.env : after.env, arn), resource: r.arn, resourceName: r.name, before: was, after: is });
    }
  }
  return { access, permissions };
}

function policiesDiffer(before: Inspection, after: Inspection, p: Principal | undefined): boolean {
  if (!p) return true;
  if (before.env.accounts.get(p.accountId) !== after.env.accounts.get(p.accountId)) return true;
  const groups = p.groups.some((g) => before.env.groups.get(g) !== after.env.groups.get(g));
  const policies = [...p.attached, ...p.groups.flatMap((g) => before.env.groups.get(g)?.attached ?? []), ...(p.boundary ? [p.boundary] : [])];
  return groups || policies.some((a) => before.env.managedPolicies.get(a) !== after.env.managedPolicies.get(a));
}

function levelFor(engine: AttackEngine, p: Principal | undefined, r: Resource): Access {
  if (!p) return 'none';
  const subject = { type: 'principal' as const, state: baseState(p) };
  const data = DATA_ACCESS[r.type];
  const read = engine.readChecks(subject, r) !== null;
  const write = data !== undefined && engine.auth.decide({ subject, action: data.write, resource: data.resource.replace('@', r.arn) }).verdict !== 'deny';
  return read && write ? 'read and write' : read ? 'read' : write ? 'write' : 'none';
}
