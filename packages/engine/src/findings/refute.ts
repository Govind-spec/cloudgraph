import type { AttackEngine, Blocked, Exploration } from '../attack/engine.ts';
import { DATA_ACCESS, TECHNIQUES, type TechniqueId } from '../attack/techniques.ts';
import type { Principal, Resource } from '../model/types.ts';
import { baseState, compilePolicy, type Decision } from '../policy/authorizer.ts';
import { asArray, type RawStatement } from '../policy/document.ts';
import { matches } from '../policy/pattern.ts';
import { stableId } from './ids.ts';
import { list, nameOf } from './names.ts';
import { probe } from './privileges.ts';
import { COMBINATIONS, RULES } from './rules.ts';
import type { Refutation } from './types.ts';
import { statementView } from './view.ts';

/**
 * Findings that would be wrong. A scanner that looks at identity policies alone reports "can attach a policy
 * to itself" as a path to administrator. When a boundary, an SCP or a key policy stops that path, saying so
 * (and naming the control) saves somebody an investigation, and shows which guardrails are load-bearing.
 */
export function refute(engine: AttackEngine, explorations: ReadonlyMap<string, Exploration>, reachesAdmin: (principal: Principal) => boolean, exposed: ReadonlySet<string>): Refutation[] {
  const result: Refutation[] = [];
  for (const [arn, exploration] of explorations) {
    const principal = engine.env.principals.get(arn);
    if (!principal || reachesAdmin(principal)) continue;
    result.push(
      ...capped(engine, principal, exploration),
      ...blocked(engine, principal, notReached(engine.localMoves(engine.initialState(principal)).blocked, exploration)),
      ...undecryptable(engine, principal, exploration),
      ...combinations(engine, principal),
    );
  }
  return [...result, ...notPublic(engine, exposed)];
}

/** Leaves out identities that are taken over in some other way: nothing contained those. */
function notReached(attempts: readonly Blocked[], exploration: Exploration): Blocked[] {
  const controlled = new Set([...exploration.nodes.values()].flatMap((n) => (n.subject.type === 'principal' ? [n.subject.state.principal.arn] : [])));
  return attempts.filter((b) => !controlled.has(b.target) || !/^(assume-role|passrole|create-access-key|update-trust-policy)/.test(b.technique));
}

/** The mutation succeeds, but the resulting state is still not an administrator. */
function capped(engine: AttackEngine, principal: Principal, exploration: Exploration): Refutation[] {
  const byTechnique = new Map<TechniqueId, { targets: Set<string>; failed: Decision }>();
  for (const node of exploration.nodes.values()) {
    if (node.subject.type !== 'principal' || !node.subject.state.identityOpen) continue;
    const { failed } = engine.admin(node.subject.state);
    const derivation = node.derivation;
    if (!failed || derivation?.type !== 'merge' || !derivation.change.mutation.open) continue;
    const { step } = derivation.change;
    if (step.actor !== principal.arn) continue;
    const entry = byTechnique.get(step.technique);
    if (entry) entry.targets.add(node.subject.state.principal.arn);
    else byTechnique.set(step.technique, { targets: new Set([node.subject.state.principal.arn]), failed });
  }
  return [...byTechnique].map(([technique, { targets, failed }]) => {
    const names = [...targets].map((t) => nameOf(engine.env, t));
    const name = nameOf(engine.env, principal.arn);
    const self = targets.size === 1 && targets.has(principal.arn);
    return refutation(principal, technique, [...targets], failed, {
      claim: `${name} can ${TECHNIQUES[technique].name.toLowerCase()} (${self ? 'itself' : list(names)}), which looks like a path to administrator.`,
      reason: `Even with every permission granted, ${self ? name : 'the result'} still cannot use ${failed.action}: ${why(failed)}.`,
    });
  });
}

/** The identity policy allows the technique, and another control stops the call itself. */
function blocked(engine: AttackEngine, principal: Principal, attempts: readonly Blocked[]): Refutation[] {
  const groups = new Map<string, Blocked[]>();
  for (const b of attempts) {
    const key = `${b.technique}|${b.decision.blockedBy ?? b.decision.code}`;
    const group = groups.get(key);
    if (group) group.push(b);
    else groups.set(key, [b]);
  }
  return [...groups.values()].map((group) => {
    const { technique, decision } = group[0] as Blocked;
    const targets = [...new Set(group.map((b) => b.target))];
    const trust = technique === 'assume-role' ? engine.env.principals.get(targets[0] as string)?.trust : null;
    const condition = decision.code === 'RESOURCE_NO_ALLOW' ? asArray(trust?.document.Statement).find((s) => s.Condition)?.Condition : undefined;
    const noDevice = condition && principal.credentials?.mfa === false && /multifactorauth/i.test(JSON.stringify(condition));
    return refutation(principal, technique, targets, decision, {
      claim: `The identity policy of ${nameOf(engine.env, principal.arn)} allows ${decision.action} on ${list(targets.map((t) => nameOf(engine.env, t)))}.`,
      reason: condition
        ? `The trust policy requires ${conditionText(condition)}${noDevice ? `, and ${nameOf(engine.env, principal.arn)} has no MFA device and may not enroll one` : ''}.`
        : `The request is denied: ${why(decision)}.`,
    });
  });
}

/** Read access to encrypted data without the right to decrypt it. */
function undecryptable(engine: AttackEngine, principal: Principal, exploration: Exploration): Refutation[] {
  const reached = new Set(exploration.paths.flatMap((p) => (p.goal.type === 'data' ? [p.goal.resource] : [])));
  const groups = new Map<string, { resources: Resource[]; read: string; decrypt: Decision }>();
  const subject = { type: 'principal' as const, state: engine.initialState(principal) };
  for (const r of engine.env.resources.values()) {
    const access = DATA_ACCESS[r.type];
    if (!access || !r.kmsKey || r.accountId !== principal.accountId || (r.sensitivity !== 'confidential' && r.sensitivity !== 'restricted')) continue;
    const read = access.read.filter((action) => engine.couldReach(subject, action, r)).map((action) => engine.auth.decide({ subject, action, resource: access.resource.replace('@', r.arn) })).find((d) => d.verdict !== 'deny');
    if (!read || reached.has(r.arn) || engine.readChecks(subject, r) || engine.openChecks(subject, r)) continue;
    const decrypt = engine.auth.decide({ subject, action: 'kms:Decrypt', resource: r.kmsKey, context: { 'kms:ViaService': `${access.via}.${r.region}.amazonaws.com` } });
    const key = `${r.kmsKey}|${read.action}|${decrypt.code}`;
    const group = groups.get(key);
    if (group) group.resources.push(r);
    else groups.set(key, { resources: [r], read: read.action, decrypt });
  }
  const name = nameOf(engine.env, principal.arn);
  return [...groups.values()].map(({ resources, read, decrypt }) =>
    refutation(principal, 'read-data', resources.map((r) => r.arn), decrypt, {
      claim: `${name} is allowed ${read} on ${list(resources.map((r) => r.name))}, which ${resources.length > 1 ? 'hold' : 'holds'} ${resources.some((r) => r.sensitivity === 'restricted') ? 'restricted' : 'confidential'} data.`,
      reason: `The data is encrypted and ${name} cannot decrypt it: ${why(decrypt)}.`,
    }),
  );
}

/** A dangerous combination on paper, of which one part is taken away by a guardrail. */
function combinations(engine: AttackEngine, principal: Principal): Refutation[] {
  return COMBINATIONS.flatMap(({ rule, abilities }) => {
    let stopped: Decision | null = null;
    for (const { anyOf } of abilities) {
      const decisions = anyOf.filter((a) => engine.mayAllow(baseState(principal), a)).map((a) => probe(engine, principal, a));
      if (decisions.some((d) => d.verdict !== 'deny')) continue;
      const near = decisions.find((d) => d.identityGrants && d.blockedBy !== 'identity');
      if (!near) return [];
      stopped ??= near;
    }
    if (!stopped) return [];
    const name = nameOf(engine.env, principal.arn);
    return [{
      ...refutation(principal, 'read-data', [], stopped, {
        claim: `The identity policy of ${name} grants a dangerous combination: ${RULES[rule].title.replace(/^Can /, 'it can ')}.`,
        reason: `${stopped.action} is denied: ${why(stopped)}.`,
      }),
      id: stableId('refuted', principal.arn, rule, abilities[0]?.name ?? ''),
      kind: 'combination' as const,
      techniqueName: RULES[rule].title,
    }];
  });
}

/** A resource policy that names everyone, on a resource that is not public after all. */
function notPublic(engine: AttackEngine, exposed: ReadonlySet<string>): Refutation[] {
  const result: Refutation[] = [];
  for (const r of engine.env.resources.values()) {
    const access = DATA_ACCESS[r.type];
    if (!access || !r.policy || exposed.has(r.arn) || engine.env.intent.publicResources.includes(r.arn)) continue;
    const open = compilePolicy(r.policy).statements.find((s) => s.effect === 'Allow' && s.principals?.any);
    if (!open) continue;
    const subject = { type: 'anonymous' as const };
    const decisions = [...access.read, access.write].map((action) => engine.auth.decide({ subject, action, resource: access.resource.replace('@', r.arn) }));
    const allowed = decisions.find((d) => d.verdict !== 'deny');
    const byAccess = engine.closedToOutsiders(subject, r);
    if (allowed && !byAccess) continue;
    // Prefer the action that the statement is about over one it never mentions.
    const decision = allowed ?? decisions.find((d) => open.actions?.some((a) => matches(a, d.action.toLowerCase()))) ?? (decisions[0] as Decision);
    const reason =
      byAccess && decision.verdict !== 'deny'
        ? 'Block Public Access is on, so S3 ignores public statements'
        : `Anonymous requests are denied: ${decision.code === 'RESOURCE_NO_ALLOW' && open.raw.Condition ? `the statement also requires ${conditionText(open.raw.Condition)}` : why(decision)}`;
    result.push({
      id: stableId('refuted', r.arn, 'public'), kind: 'exposure', principal: r.arn, technique: 'read-data', techniqueName: 'Public access', targets: [r.arn],
      claim: `The policy of ${r.name} allows Principal "*", which looks like public access.`,
      reason: `${reason}.`,
      layer: byAccess && decision.verdict !== 'deny' ? 'Block Public Access' : layerName(decision),
      blockers: decision.blockers.length ? decision.blockers.map(statementView) : [statementView({ statement: open, layer: 'resource' })],
    });
  }
  return result;
}

function refutation(principal: Principal, technique: TechniqueId, targets: string[], decision: Decision, text: { claim: string; reason: string }): Refutation {
  return {
    id: stableId('refuted', principal.arn, technique, ...[...targets].sort()),
    kind: technique === 'read-data' ? 'data' : 'escalation',
    principal: principal.arn,
    technique,
    techniqueName: TECHNIQUES[technique].name,
    targets,
    ...text,
    layer: layerName(decision),
    blockers: decision.blockers.map(statementView),
  };
}

/** `{ StringEquals: { 'aws:PrincipalOrgID': 'o-1' } }` → `aws:PrincipalOrgID StringEquals o-1` */
export const conditionText = (condition: NonNullable<RawStatement['Condition']>): string =>
  Object.entries(condition)
    .flatMap(([operator, block]) => Object.entries(block).map(([key, value]) => `${key} ${operator} ${list(asArray(value).map(String))}`))
    .join(' and ');

const LAYERS: Record<string, string> = {
  scp: 'Service control policy', rcp: 'Resource control policy', resource: 'Resource policy', identity: 'Identity policy', boundary: 'Permissions boundary',
};
const layerName = (d: Decision): string => (d.code === 'CONDITIONS_CONFLICT' ? 'Policy condition' : (LAYERS[d.blockedBy ?? ''] ?? 'Policy'));

/** One clause that says what stopped a request. */
export function why(d: Decision): string {
  const blocker = d.blockers[0];
  const where = blocker ? `${LAYERS[blocker.layer]?.toLowerCase()} “${blocker.statement.policy.name}”${blocker.target ? ` on ${blocker.target}` : ''}` : '';
  switch (d.code) {
    case 'EXPLICIT_DENY':
      return `an explicit Deny in ${where} matches`;
    case 'SCP_NO_ALLOW':
      return 'no service control policy allows it';
    case 'BOUNDARY_NO_ALLOW':
      return 'the permissions boundary does not include it';
    case 'RESOURCE_NO_ALLOW':
      return d.action === 'kms:Decrypt' ? 'the key policy does not grant it' : 'the resource policy does not grant it';
    case 'IDENTITY_NO_ALLOW':
      return 'no identity policy grants it';
    case 'CONDITIONS_CONFLICT':
      return blocker ? `the conditions can never all be met because of ${where}` : 'the conditions can never all be met at once';
    case 'ALLOWED':
      return 'it is allowed';
  }
}
