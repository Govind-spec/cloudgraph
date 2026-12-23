/** Plain, serializable projections of engine objects: safe to post to a worker, write to JSON or keep around. */
import type { Path, Step } from '../attack/engine.ts';
import { subjectId } from '../attack/engine.ts';
import { TECHNIQUES, type TechniqueId } from '../attack/techniques.ts';
import type { Decision, LayerName, Requirement, StatementHit, Verdict } from '../policy/authorizer.ts';
import type { Environment } from '../model/types.ts';
import type { PolicyKind, RawStatement } from '../policy/document.ts';
import { nameOf } from './names.ts';

export interface StatementView {
  policyId: string;
  policyName: string;
  policyKind: PolicyKind;
  owner: string | null;
  index: number;
  sid: string | null;
  layer: LayerName;
  target: string | null;
  statement: RawStatement;
}

export interface CheckView {
  action: string;
  resource: string;
  verdict: Verdict;
  requirements: Requirement[];
  grants: StatementView[];
}

export interface StepView {
  technique: TechniqueId;
  name: string;
  reference: string[];
  advice: string;
  actor: string;
  actorName: string;
  target: string;
  targetName: string;
  gain: string;
  sanctioned: boolean;
  ease: number;
  requirements: Requirement[];
  checks: CheckView[];
}

export interface PathView {
  start: string;
  goal: Path['goal'];
  likelihood: number;
  steps: StepView[];
  alternatives: { technique: TechniqueId; name: string }[];
}

export function statementView(hit: StatementHit): StatementView {
  const { statement, layer, target } = hit;
  return {
    policyId: statement.policy.id,
    policyName: statement.policy.name,
    policyKind: statement.policy.kind,
    owner: statement.policy.owner ?? null,
    index: statement.index,
    sid: statement.sid ?? null,
    layer,
    target: target ?? null,
    statement: statement.raw,
  };
}

export const checkView = (d: Decision): CheckView => ({
  action: d.action,
  resource: d.resource,
  verdict: d.verdict,
  requirements: d.requirements,
  grants: d.grants.map(statementView),
});

export function stepView(env: Environment, step: Step): StepView {
  const { name, reference, advice } = TECHNIQUES[step.technique];
  return {
    technique: step.technique,
    name,
    reference,
    advice,
    actor: step.actor,
    actorName: nameOf(env, step.actor),
    target: step.target,
    targetName: nameOf(env, step.target),
    gain: step.gain,
    sanctioned: step.sanctioned,
    ease: step.ease,
    requirements: step.requirements,
    checks: step.checks.map(checkView),
  };
}

export const pathView = (env: Environment, path: Path): PathView => ({
  start: subjectId(path.start),
  goal: path.goal,
  likelihood: path.likelihood,
  steps: path.steps.map((s) => stepView(env, s)),
  alternatives: path.alternatives.map((technique) => ({ technique, name: TECHNIQUES[technique].name })),
});
