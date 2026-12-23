import type { Account, Environment, Principal, Resource, Sensitivity } from '../model/types.ts';
import { requirementEase, requirementKey, type Step } from '../attack/engine.ts';
import { TECHNIQUES } from '../attack/techniques.ts';
import type { Requirement, Subject } from '../policy/authorizer.ts';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

/**
 * score = impact × likelihood × exposure × breadth, on a 0–100 scale.
 *
 * Every factor is listed with its value and the points it adds or removes, in order, so a score can be
 * recomputed by hand from its explanation. See docs/risk-scoring.md.
 */
export interface RiskFactor {
  kind: 'impact' | 'step' | 'requirement' | 'exposure' | 'breadth';
  label: string;
  /** Impact is a point value; everything else is a multiplier. */
  value: number;
  points: number;
}

export interface Risk {
  score: number;
  severity: Severity;
  factors: RiskFactor[];
}

export const SEVERITY_FLOOR: Record<Severity, number> = { critical: 70, high: 50, medium: 30, low: 10, info: 0 };

export const severityOf = (score: number): Severity =>
  (Object.entries(SEVERITY_FLOOR) as [Severity, number][]).find(([, floor]) => score >= floor)?.[0] ?? 'info';

export const ADMIN_IMPACT: Record<Account['environment'], number> = {
  management: 100,
  production: 100,
  security: 95,
  shared: 90,
  unknown: 85,
  staging: 75,
  development: 60,
};

export const DATA_IMPACT: Record<Sensitivity, number> = { restricted: 90, confidential: 70, internal: 40, public: 5 };

export interface Exposure {
  value: number;
  label: string;
}

/** How likely it is that an attacker starts out as this subject. */
export function exposureOf(env: Environment, subject: Subject): Exposure {
  switch (subject.type) {
    case 'anonymous':
      return { value: 1, label: 'Starts from the internet, without credentials' };
    case 'federated':
      return { value: 1, label: 'Starts from any account at the identity provider' };
    case 'external':
      return env.intent.trustedAccounts.includes(subject.accountId)
        ? { value: 0.75, label: `Starts from third-party account ${subject.accountId}` }
        : { value: 1, label: 'Starts from any AWS account' };
    case 'service':
      return { value: 0.5, label: 'Starts from an AWS service' };
    case 'principal':
      return principalExposure(env, subject.state.principal);
  }
}

export function principalExposure(env: Environment, p: Principal): Exposure {
  if (p.kind === 'user') {
    const c = p.credentials;
    if (!c) return { value: 0.8, label: `${p.name} is a user with long-term credentials` };
    if (c.console && !c.mfa) return { value: 0.9, label: `${p.name} signs in with a password and no MFA` };
    if (c.accessKeys.length) return { value: 0.8, label: `${p.name} has a long-term access key` };
    return { value: 0.65, label: `${p.name} signs in with MFA` };
  }
  const hosts = [...env.resources.values()].filter((r) => r.role === p.arn);
  const exposed = hosts.find((r) => r.internetFacing);
  if (exposed) return { value: 0.85, label: `${p.name} runs on ${exposed.name}, which faces the internet` };
  if (hosts.length) return { value: 0.6, label: `${p.name} runs on internal workload ${(hosts[0] as Resource).name}` };
  return { value: 0.6, label: `${p.name} is a role that has to be assumed first` };
}

export interface RiskInput {
  impact: { value: number; label: string };
  steps?: readonly Step[];
  /** Conditions beyond those of the steps, for example MFA on the administrator access that is reached. */
  requirements?: readonly Requirement[];
  exposure?: Exposure;
  /** Number of identities inside the environment that can start here. */
  breadth?: number;
}

export function scoreRisk(input: RiskInput): Risk {
  const factors: RiskFactor[] = [];
  let score = input.impact.value;
  factors.push({ kind: 'impact', label: input.impact.label, value: input.impact.value, points: score });
  const multiply = (kind: RiskFactor['kind'], label: string, value: number): void => {
    const next = Math.min(100, score * value);
    factors.push({ kind, label, value, points: next - score });
    score = next;
  };
  if (input.exposure) multiply('exposure', input.exposure.label, input.exposure.value);
  const met = new Set<string>();
  const require = (requirements: readonly Requirement[]): void => {
    for (const r of requirements) {
      if (r.control === 'caller' || met.has(requirementKey(r))) continue;
      met.add(requirementKey(r));
      multiply('requirement', `Only works ${describeRequirement(r.key, r.value)}`, requirementEase(r));
    }
  };
  (input.steps ?? []).forEach((step, i) => {
    multiply('step', `Step ${i + 1}: ${TECHNIQUES[step.technique].name.toLowerCase()}`, step.ease);
    require(step.requirements);
  });
  require(input.requirements ?? []);
  if (input.breadth && input.breadth > 1) {
    multiply('breadth', `${input.breadth} of your own identities can start here`, Math.min(1.2, 1 + 0.05 * Math.log2(input.breadth)));
  }
  score = Math.round(score);
  return { score, severity: severityOf(score), factors };
}

export function describeRequirement(key: string, value: string | null): string {
  switch (key.toLowerCase()) {
    case 'aws:multifactorauthpresent':
      return value === 'true' ? 'with an MFA session' : 'without MFA';
    case 'aws:multifactorauthage':
      return 'with a recent MFA sign-in';
    case 'aws:sourceip':
      return value ? `from network address ${value}` : 'without a source IP';
    case 'aws:sourcevpce':
      return value ? `through VPC endpoint ${value}` : 'outside a VPC endpoint';
    case 'aws:sourcevpc':
      return value ? `from VPC ${value}` : 'outside the VPC';
    case 'sts:externalid':
      return 'with the agreed external ID';
    default:
      return value === null ? `when ${key} is absent` : `when ${key} is ${value}`;
  }
}
