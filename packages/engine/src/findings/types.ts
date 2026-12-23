import type { AdminLevel } from '../attack/engine.ts';
import type { TechniqueId } from '../attack/techniques.ts';
import type { Account, Sensitivity } from '../model/types.ts';
import type { Decision, Requirement } from '../policy/authorizer.ts';
import type { Exposure, Risk } from './risk.ts';
import type { Category, RuleId } from './rules.ts';
import type { StatementView, StepView } from './view.ts';

/** An identity that can start an attack, with the steps that lead from it to the root of the finding. */
export interface EntryPoint {
  id: string;
  name: string;
  exposure: Exposure;
  lead: StepView[];
  score: number;
}

export type FindingGoal =
  | { type: 'admin'; account: string; via: string; requirements: Requirement[] }
  | { type: 'data'; resources: string[] };

export interface Finding {
  id: string;
  rule: RuleId;
  category: Category;
  title: string;
  summary: string;
  account: string;
  /** Identities or resources the finding is about. More than one when they share the same cause. */
  subjects: string[];
  goal: FindingGoal | null;
  /** The attack path, starting at a subject. Empty for findings that are not about a path. */
  steps: StepView[];
  /** Other techniques that lead to the same result. */
  alternatives: { technique: TechniqueId; name: string }[];
  /** Who can start here, most exposed first. */
  entryPoints: EntryPoint[];
  /** For exposure: who from outside is let in directly, by the ID used in the graph. */
  outsiders: string[];
  /** Policy statements that cause the finding. */
  evidence: StatementView[];
  facts: { label: string; value: string }[];
  recommendation: string;
  risk: Risk;
  /** Another finding whose fix makes this one moot, or null. */
  coveredBy: string | null;
}

/** Something a permission scanner would report, together with the control that stops it. */
export interface Refutation {
  id: string;
  kind: 'escalation' | 'data' | 'exposure' | 'combination';
  /** The identity, or for exposure the resource, that the claim is about. */
  principal: string;
  technique: TechniqueId;
  techniqueName: string;
  targets: string[];
  claim: string;
  reason: string;
  /** The control that holds. */
  layer: string;
  blockers: StatementView[];
}

export interface PrincipalSummary {
  arn: string;
  name: string;
  kind: 'user' | 'role';
  account: string;
  admin: AdminLevel;
  authorizedAdmin: boolean;
  serviceLinked: boolean;
  exposure: Exposure;
  boundary: string | null;
  /** Accounts this identity can become administrator of, including its own if it already is. */
  reachesAdmin: string[];
  /** Sensitive resources it can read, directly or after an attack. */
  reachesData: string[];
  usage: UsageSummary | null;
  lastUsedAt: string | null;
}

export interface UsageSummary {
  granted: number;
  used: number;
  /** Granted actions whose use the record cannot rule out. */
  uncertain: number;
  /** Granted, unused permissions-management actions. */
  unusedPrivileged: string[];
  unusedWrite: number;
}

export interface ResourceSummary {
  arn: string;
  name: string;
  type: string;
  account: string;
  sensitivity: Sensitivity;
  internetFacing: boolean;
  role: string | null;
  kmsKey: string | null;
  /** Principals and outsiders that can read it directly. */
  readers: string[];
  /** Those that can only read it after an attack. */
  reachableBy: string[];
}

export interface Analysis {
  name: string;
  asOf: string;
  accounts: { id: string; name: string; environment: Account['environment']; isManagement: boolean }[];
  findings: Finding[];
  refutations: Refutation[];
  principals: PrincipalSummary[];
  resources: ResourceSummary[];
  warnings: string[];
  stats: { principals: number; resources: number; policies: number; evaluations: number; states: number; milliseconds: number };
}

export type { Decision };
