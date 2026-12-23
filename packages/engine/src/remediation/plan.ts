import { AttackEngine } from '../attack/engine.ts';
import { inspect, type Inspection, type TracedPath } from '../findings/analyze.ts';
import { list, nameOf } from '../findings/names.ts';
import type { Severity } from '../findings/risk.ts';
import type { Analysis, Finding } from '../findings/types.ts';
import type { Environment } from '../model/types.ts';
import { baseState, type PrincipalState, type Query } from '../policy/authorizer.ts';
import { changesBetween, type Change } from './changes.ts';
import { applyEdits, type Edit } from './edits.ts';
import { fixesForFinding, fixesForPath, type Fix } from './fixes.ts';
import { exceedsLimits } from './limits.ts';
import { brokenUses, type BrokenUse } from './usage.ts';

export interface RiskLevel {
  /**
   * For every identity and resource, the score of its worst finding, added up. Counting only the worst one keeps the
   * number honest: taking permissions away can split one severe finding into several milder ones, and that must not
   * look like an increase.
   */
  total: number;
  counts: Record<Severity, number>;
  /** Identities, inside or outside, with an unintended way to administrator access or sensitive data. */
  exposed: number;
}

export interface PlannedFix {
  id: string;
  title: string;
  rationale: string;
  edits: Edit[];
  changes: Change[];
  /** Recorded use that would be denied. */
  breaks: BrokenUse[];
  /** Permissions that go away, and of which AWS does not record whether they are used. */
  mayBreak: BrokenUse[];
  unverified: boolean;
  affects: string[];
  /** Findings that disappear at this point in the plan. */
  resolves: { id: string; title: string; severity: Severity }[];
  after: RiskLevel;
}

export interface Plan {
  before: RiskLevel;
  after: RiskLevel;
  fixes: PlannedFix[];
  /** Findings that remain when everything has been applied. */
  /** Some of them only exist with the changes in place, because a path was closed and a longer one is left. */
  remaining: { id: string; title: string; summary: string; severity: Severity; score: number; reason: string }[];
  /** What the snapshot lacks. The plan can only be as complete as its input. */
  warnings: string[];
  /** How the solution was found. */
  search: { paths: number; candidates: number; rounds: number };
}

export type Progress = (done: number, total: number, label: string) => void;

const MAX_ROUNDS = 12;
const MAX_ATTEMPTS = 40;
const WORTH_FIXING = 25;

/**
 * Finds a cheap set of changes that breaks every known attack path, then deals with what is left.
 *
 * Choosing the changes is a minimum-cost hitting set: each path has to be cut at least once, and a good cut is shared
 * by many paths. The paths are not all known in advance, because closing the easiest route can make the attacker take
 * another one. So the plan is built in rounds (an implicit hitting set): solve for the paths known so far, apply the
 * solution to a copy of the environment, analyze it again from scratch, and add any path that is still there.
 * It ends when the analysis finds none, which also proves that the plan works.
 */
export function plan(start: Inspection, progress: Progress = () => {}): Plan {
  const { env } = start;
  const known = new Map<string, { trace: TracedPath; engine: AttackEngine }>();
  const candidates = new Map<string, Candidate>();
  const add = (inspection: Inspection): boolean => {
    let added = false;
    for (const trace of inspection.traces) {
      const key = keyOf(trace);
      if (known.has(key)) continue;
      const fixes = fixesForPath(inspection.engine, trace);
      known.set(key, { trace, engine: inspection.engine });
      added = true;
      for (const f of fixes) if (!candidates.has(f.id)) candidates.set(f.id, evaluate(start.engine, f));
    }
    return added;
  };

  add(start);
  /** Fixes that turned out to break something together with others. */
  const excluded = new Set<string>();
  let chosen: Candidate[] = [];
  let current = start;
  let rounds = 0;
  for (let attempt = 0; rounds < MAX_ROUNDS && attempt < MAX_ATTEMPTS; attempt++) {
    progress(rounds + 1, MAX_ROUNDS, 'Looking for a set of changes that breaks every path');
    const paths = [...known.values()];
    // Changes that would break something in use are never applied automatically. Paths that only they can cut stay
    // open and are listed for a decision.
    const cuts = [...candidates.values()].filter((c) => isAutomatic(c) && !excluded.has(c.fix.id)).map((c) => ({ c, cost: c.cost, hits: new Set(paths.flatMap(({ trace }, i) => (cutsPath(c, trace, start.engine) ? [i] : []))) }));
    chosen = hittingSet(paths.length, cuts.filter((x) => x.hits.size > 0)).map((x) => x.c);
    const conflict = firstConflict(start, chosen);
    if (conflict) {
      excluded.add(conflict.fix.id);
      continue;
    }
    rounds++;
    current = inspect(applyEdits(env, chosen.flatMap((c) => c.fix.edits)));
    if (!add(current)) break;
  }

  // What is left are findings without a path: public data, unused access, missing MFA and so on.
  const extra: Candidate[] = [];
  for (const finding of current.analysis.findings) {
    if (finding.coveredBy || finding.steps.length || finding.risk.score < WORTH_FIXING) continue;
    const options = fixesForFinding(current.engine, finding).map((f) => evaluate(start.engine, f)).filter(isAutomatic).sort((a, b) => a.cost - b.cost);
    const best = options[0];
    if (best && ![...chosen, ...extra].some((c) => c.fix.id === best.fix.id) && !firstConflict(start, [...chosen, ...extra, best])) extra.push(best);
  }

  const ordered = order([...chosen, ...extra], start);
  const fixes: PlannedFix[] = [];
  let before = start;
  const apply = (c: Candidate, always = false): boolean => {
    const next = inspect(applyEdits(before.env, c.fix.edits));
    if (!always && sameResult(before.analysis, next.analysis)) return false;
    fixes.push({
      id: c.fix.id, title: c.fix.title, rationale: c.fix.rationale, edits: c.fix.edits, affects: c.fix.affects,
      changes: changesBetween(before.env, next.env),
      ...effectOn(c.fix, brokenUses(before.engine, next.engine)),
      resolves: resolvedBy(before.analysis, next.analysis),
      after: levelOf(next.analysis),
    });
    before = next;
    return true;
  };
  // A change can turn out to be unnecessary once the others are in place. Those are left out.
  let done = 0;
  const skipped = ordered.filter((c) => {
    progress(++done, ordered.length, 'Checking the effect of each change');
    return !apply(c);
  });
  // Others only work together, because each closes one of several routes to the same goal.
  if (before.traces.length) {
    const after = (list: Candidate[]): Analysis => inspect(applyEdits(before.env, list.flatMap((c) => c.fix.edits))).analysis;
    const all = after(skipped);
    skipped.reduce((needed, c) => {
      const rest = needed.filter((x) => x !== c);
      return sameResult(all, after(rest)) ? rest : needed;
    }, skipped).forEach((c) => apply(c, true));
  }
  return {
    before: levelOf(start.analysis),
    after: levelOf(before.analysis),
    fixes,
    remaining: before.analysis.findings.filter((f) => !f.coveredBy).map((f) => ({ id: f.id, title: f.title, summary: f.summary, severity: f.risk.severity, score: f.risk.score, reason: reasonFor(before, f) })),
    warnings: env.warnings,
    search: { paths: known.size, candidates: candidates.size, rounds },
  };
}

/** Findings that are gone. Covered ones are only worth mentioning when nothing else is. */
function resolvedBy(before: Analysis, after: Analysis): PlannedFix['resolves'] {
  const still = new Set(after.findings.flatMap((f) => [f.id, f.title]));
  const gone = before.findings.filter((f) => !still.has(f.id) && !still.has(f.title));
  const main = gone.filter((f) => !f.coveredBy);
  return (main.length ? main : gone).map((f) => ({ id: f.id, title: f.title, severity: f.risk.severity }));
}

const sameResult = (a: Analysis, b: Analysis): boolean => {
  // By title, because a path to the same goal by another route is a finding of its own, and no progress.
  const digest = (x: Analysis): string => x.findings.map((f) => `${f.title}:${f.risk.score}:${f.subjects.length}`).sort().join();
  return digest(a) === digest(b);
};

/** Why the plan leaves a finding open. */
function reasonFor(at: Inspection, finding: Finding): string {
  const trace = at.traces.find((t) => t.finding === finding.id);
  const fixes = trace ? fixesForPath(at.engine, trace) : fixesForFinding(at.engine, finding);
  if (!fixes.length) return finding.recommendation;
  const candidates = fixes.map((f) => evaluate(at.engine, f));
  // A fix that only moves the path elsewhere is not one.
  const solves = (c: Candidate): boolean => !trace || inspect(c.env).analysis.findings.every((f) => f.title !== finding.title);
  if (candidates.some((c) => isAutomatic(c) && solves(c))) return finding.recommendation;
  const actions = candidates.flatMap((c) => c.breaks.map((b) => b.action));
  const admins = candidates.flatMap((c) => c.fix.reduces.map((a) => nameOf(at.env, a)));
  const reasons = [actions.length ? `break something that is in use (${list(actions)})` : '', admins.length ? `take permissions from an approved administrator (${list(admins)})` : ''].filter(Boolean);
  if (!reasons.length) return finding.recommendation;
  return `Every automatic fix would ${reasons.join(' or ')}. This needs a decision by the owner.`;
}

export function levelOf(a: Analysis): RiskLevel {
  const counts: RiskLevel['counts'] = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const worst = new Map<string, number>();
  const raise = (id: string, score: number): void => void worst.set(id, Math.max(worst.get(id) ?? 0, score));
  const exposed = new Set<string>();
  for (const f of a.findings) {
    if (!f.coveredBy) counts[f.risk.severity]++;
    if (f.goal) {
      for (const e of f.entryPoints) {
        exposed.add(e.id);
        raise(e.id, e.score);
      }
    } else for (const s of f.subjects) raise(s, f.risk.score);
  }
  return { total: [...worst.values()].reduce((n, x) => n + x, 0), counts, exposed: exposed.size };
}

/** Options for a single finding, each tried out on its own. */
export function optionsFor(start: Inspection, finding: Finding): (PlannedFix & { solves: boolean })[] {
  const trace = start.traces.find((t) => t.finding === finding.id);
  const fixes = trace ? fixesForPath(start.engine, trace) : fixesForFinding(start.engine, finding);
  return fixes
    .map((f) => evaluate(start.engine, f))
    .filter((c) => !trace || cutsPath(c, trace, start.engine))
    .sort((a, b) => a.cost - b.cost)
    .slice(0, 5)
    .map((c) => {
      const next = inspect(c.env);
      const still = new Set(next.analysis.findings.map((f) => f.id));
      return {
        id: c.fix.id, title: c.fix.title, rationale: c.fix.rationale, edits: c.fix.edits, affects: c.fix.affects,
        changes: changesBetween(start.env, next.env), breaks: c.breaks, mayBreak: c.mayBreak, unverified: c.unverified,
        resolves: resolvedBy(start.analysis, next.analysis),
        after: levelOf(next.analysis),
        solves: !still.has(finding.id),
      };
    });
}

// -------------------------------------------------------------------- candidates

interface Candidate {
  fix: Fix;
  env: Environment;
  engine: AttackEngine;
  breaks: BrokenUse[];
  mayBreak: BrokenUse[];
  unverified: boolean;
  cost: number;
}

const isAutomatic = (c: Candidate): boolean => c.breaks.length === 0 && c.fix.reduces.length === 0;

/** Losing something that may be in use makes a change unverified, whatever the fix itself knows about it. */
function effectOn(fix: Fix, lost: readonly BrokenUse[]): Pick<Candidate, 'breaks' | 'mayBreak' | 'unverified'> {
  const mayBreak = lost.filter((b) => !b.certain);
  return { breaks: lost.filter((b) => b.certain), mayBreak, unverified: fix.unverified || mayBreak.length > 0 };
}

/** Breaking something that is in use weighs far more than any amount of editing. */
function evaluate(before: AttackEngine, fix: Fix): Candidate {
  const env = applyEdits(before.env, fix.edits);
  const engine = new AttackEngine(env);
  const effect = effectOn(fix, brokenUses(before, engine));
  const cost = fix.effort + 5 * effect.breaks.length + (effect.unverified ? 0.8 : 0) + 0.05 * fix.affects.length;
  return { fix, env, engine, ...effect, cost };
}

/** Changes that are fine on their own can break something together, or make a policy too long. Finds the first that does. */
function firstConflict(start: Inspection, candidates: readonly Candidate[]): Candidate | null {
  const failsWith = (list: readonly Candidate[]): boolean => {
    const env = applyEdits(start.env, list.flatMap((c) => c.fix.edits));
    return exceedsLimits(start.env, env) || brokenUses(start.engine, new AttackEngine(env)).some((b) => b.certain);
  };
  if (!candidates.length || !failsWith(candidates)) return null;
  const i = candidates.findIndex((_, n) => failsWith(candidates.slice(0, n + 1)));
  return candidates[i] ?? null;
}

const keyOf = (t: TracedPath): string => {
  const goal = t.path.goal.type === 'admin' ? t.path.goal.account : t.path.goal.resource;
  // The checks are part of the key: the same step through another action is another path to cut.
  return `${goal} ${t.steps.map((s) => `${s.actor}>${s.technique}>${s.target}(${s.checks.map((c) => `${c.action} ${c.resource}`).join()})`).join(' ')}`;
};

/** Replays the decisions of a path in the changed environment. The path is cut when one of them no longer holds. */
function cutsPath({ env, engine }: Candidate, trace: TracedPath, original: AttackEngine): boolean {
  for (const step of trace.steps) {
    if (step.precondition && !step.precondition(env)) return true;
    for (const check of step.checks) {
      const query = rebase(check.query, env, original.env);
      if (!query || engine.auth.decide(query).verdict === 'deny') return true;
    }
  }
  if (trace.path.goal.type !== 'admin' || !trace.path.state) return false;
  const state = rebaseState(trace.path.state, env, original.env);
  return !state || engine.admin(state).level === 'none';
}

function rebase(query: Query, env: Environment, original: Environment): Query | null {
  if (query.subject.type !== 'principal') return query;
  const state = rebaseState(query.subject.state, env, original);
  return state && { ...query, subject: { type: 'principal', state } };
}

/** The same attacker progress, on the principal as it is after the change. */
function rebaseState(state: PrincipalState, env: Environment, original: Environment): PrincipalState | null {
  const { arn } = state.principal;
  const principal = env.principals.get(arn);
  if (!principal) return original.principals.has(arn) ? null : state; // deleted, or a role the attacker would create
  const boundary = state.boundary === state.principal.boundary ? principal.boundary : state.boundary;
  return { ...baseState(principal), ...state, principal, boundary };
}

// -------------------------------------------------------------------- optimization

interface Cut {
  cost: number;
  hits: ReadonlySet<number>;
}

/**
 * Minimum-cost set of cuts that hits every element that can be hit. Branch and bound on the element with the fewest
 * options, starting from the greedy solution. Exact unless the node budget runs out, in which case the best so far is used.
 */
export function hittingSet<T extends Cut>(size: number, cuts: readonly T[], budget = 50_000): T[] {
  const options = Array.from({ length: size }, (_, i) => cuts.filter((c) => c.hits.has(i)).sort((a, b) => a.cost - b.cost));
  const required = options.flatMap((o, i) => (o.length ? [i] : []));

  const greedy: T[] = [];
  const open = new Set(required);
  while (open.size) {
    const value = (c: T): number => [...c.hits].filter((i) => open.has(i)).length / c.cost;
    const next = cuts.reduce((a, b) => (value(b) > value(a) ? b : a));
    greedy.push(next);
    for (const i of next.hits) open.delete(i);
  }
  const costOf = (list: readonly T[]): number => list.reduce((n, c) => n + c.cost, 0);
  let best = greedy;
  let bestCost = costOf(greedy);
  let nodes = 0;
  const search = (chosen: T[], cost: number, left: number[]): void => {
    if (cost >= bestCost - 1e-9 || nodes++ > budget) return;
    if (!left.length) {
      best = chosen;
      bestCost = cost;
      return;
    }
    // Elements that share no option each need a cut of their own, which bounds the cost from below.
    const used = new Set<T>();
    let bound = cost;
    for (const i of left) {
      const o = options[i] as T[];
      if (o.some((c) => used.has(c))) continue;
      o.forEach((c) => used.add(c));
      bound += (o[0] as T).cost;
    }
    if (bound >= bestCost - 1e-9) return;
    const pick = left.reduce((a, b) => ((options[b] as T[]).length < (options[a] as T[]).length ? b : a));
    for (const c of options[pick] as T[]) search([...chosen, c], cost + c.cost, left.filter((i) => !c.hits.has(i)));
  };
  search([], 0, required);
  return best;
}

/** Most risk removed per unit of cost first. */
function order(candidates: Candidate[], start: Inspection): Candidate[] {
  const value = (c: Candidate): number => {
    const removed = start.analysis.findings
      .filter((f) => !f.coveredBy)
      .filter((f) => {
        const trace = start.traces.find((t) => t.finding === f.id);
        return trace ? cutsPath(c, trace, start.engine) : c.fix.edits.some((e) => ('principal' in e && f.subjects.includes(e.principal)) || ('role' in e && f.subjects.includes(e.role)) || ('user' in e && f.subjects.includes(e.user)) || ('resource' in e && f.subjects.includes(e.resource)));
      })
      .reduce((n, f) => n + f.risk.score, 0);
    return removed / c.cost;
  };
  return candidates.map((c) => ({ c, v: value(c) })).sort((a, b) => b.v - a.v || a.c.fix.id.localeCompare(b.c.fix.id)).map((x) => x.c);
}
