import { expandAction } from '../catalog/catalog.ts';
import type { AttachedPolicy, Environment, ManagedPolicy, Principal, Resource } from '../model/types.ts';
import { accountOf, parseArn, shortName } from '../policy/arn.ts';
import {
  Authorizer,
  baseState,
  compilePolicy,
  PRINCIPAL_TAG,
  PROBE,
  regionless,
  stateKey,
  type Decision,
  type PrincipalState,
  type Query,
  type Requirement,
  type Subject,
} from '../policy/authorizer.ts';
import type { ContextInput } from '../policy/context.ts';
import { AWS_POLICIES } from '../policy/aws-policies.ts';
import { asArray, type Statement } from '../policy/document.ts';
import { covers, intersect, parsePattern, sample } from '../policy/pattern.ts';
import { MinQueue } from './queue.ts';
import {
  DATA_ACCESS,
  HIJACK_RULES,
  KEY_CONTROL,
  PASS_ROLE_RULES,
  TECHNIQUES,
  type Call,
  type PassRoleRule,
  type TechniqueId,
} from './techniques.ts';

/**
 * Attack-path analysis as a least fixpoint.
 *
 * What an attacker has is a set of facts: principals they control, in which state, and changes
 * they have made to other principals. Each technique derives new facts from old ones. Facts are
 * only ever added, so exploring them cheapest-first (Knuth's generalization of Dijkstra's algorithm)
 * terminates and yields, for every fact, its easiest derivation. That derivation *is* the attack path,
 * and every step in it carries the policy decisions that make it possible.
 *
 * Two things follow that a graph with fixed principal-to-principal edges cannot express:
 *   - changes compose: a policy attached by one identity can be exploited through another;
 *   - changes are checked: after "attach AdministratorAccess to myself" the resulting state is evaluated
 *     again, so an identity that is still capped by its boundary or an SCP is not reported as admin.
 */

export interface Step {
  technique: TechniqueId;
  /** ARN of the acting principal, or the id of an external subject. */
  actor: string;
  target: string;
  /** The authorization decisions this step depends on. All of them are needed. */
  checks: Decision[];
  /** What the attacker has afterwards. */
  gain: string;
  /** The step uses access that was granted to exactly this principal on purpose. */
  sanctioned: boolean;
  /** Conditions the attacker has to meet that are not under their control. */
  requirements: Requirement[];
  /** Facts besides the decisions that the step depends on, such as a policy version or access key that exists. */
  precondition?: (env: Environment) => boolean;
  /** Estimated likelihood that the step succeeds once its requirements are met, in (0, 1]. */
  ease: number;
}

export interface Mutation {
  open?: true;
  boundary?: string | null;
  policy?: string;
  group?: string;
  /** Policies and group memberships that no longer count. */
  drop?: readonly string[];
  tags?: readonly string[];
  mfa?: true;
}

/**
 * Whom a change affects: one principal, or whoever has a group, a policy or a boundary at the time. The second kind
 * is what lets "join the group" and "rewrite the group's policy" add up, in either order.
 */
export type Scope = { type: 'principal' | 'group' | 'policy' | 'boundary' | 'users-of'; id: string };

type Effect =
  | { type: 'control'; state: PrincipalState; key: string }
  | { type: 'mutate'; scope: Scope; mutation: Mutation }
  | { type: 'read'; resource: string };

interface Move {
  step: Step;
  effect: Effect;
  /** The move changes nothing by itself today, only together with another one. */
  latent?: true;
}

interface Moves {
  moves: Move[];
  blocked: Blocked[];
}

/** A principal that permissions can be given to. */
interface Target {
  principal: Principal;
  /** Set for a principal that the attacker creates along the way. */
  created?: true;
}

export interface AdminTest {
  level: AdminLevel;
  /** The capability that is missing, when the level is "none". */
  failed: Decision | null;
  /** The decisions the verdict rests on, control of IAM first. */
  checks: Decision[];
  /** Capabilities that a guardrail withholds from everybody in the account, administrators included. */
  withheld: Decision[];
  requirements: Requirement[];
}

/** A technique that identity policies permit but another control stops. */
export interface Blocked {
  technique: TechniqueId;
  actor: string;
  target: string;
  decision: Decision;
}

export interface Node {
  key: string;
  subject: Subject;
  cost: number;
  /** Requirements met on the way here. Each one is paid for once: an attacker with an MFA session keeps it. */
  met: ReadonlySet<string>;
  derivation: Derivation | null;
  /** Other ways to reach the same state. */
  alternatives: Derivation[];
}

type Derivation = { type: 'move'; from: Node; step: Step } | { type: 'merge'; node: Node; change: Change };

interface Addressees {
  any: boolean;
  arns: Set<string>;
  accounts: Set<string>;
}

/** What is known about a principal that the attacker controls. */
interface Holder {
  base: Node;
  /** The state with the most changes that add permissions. */
  latest: Node;
  others: Node[];
}

interface Change {
  scope: Scope;
  mutation: Mutation;
  from: Node;
  step: Step;
}

export type Goal =
  /** `requirements` lists what the administrator access itself still depends on, such as an MFA session. */
  | { type: 'admin'; account: string; via: string; requirements: Requirement[] }
  | { type: 'data'; resource: string };

export interface Path {
  start: Subject;
  goal: Goal;
  steps: Step[];
  /** Product of the step likelihoods. */
  likelihood: number;
  /** Names of other techniques that lead from the last state change to the same result. */
  alternatives: TechniqueId[];
  /** For administrator goals, the state that has administrator access. */
  state: PrincipalState | null;
}

export interface Exploration {
  start: Subject;
  nodes: Map<string, Node>;
  paths: Path[];
}

export type AdminLevel = 'none' | 'conditional' | 'full';

const ADMIN_POLICY = 'arn:aws:iam::aws:policy/AdministratorAccess';
const MAX_POLICY_CHOICES = 40;
const MAX_NEW_PRINCIPALS = 4;
const MAX_ALTERNATIVES = 24;

type Probe = [action: string, resource: string, context?: ContextInput];

/** Somebody else's identity, without a boundary. `{account}` is filled in. */
const ANY_ROLE = 'arn:aws:iam::{account}:role/cloudgraph-probe';
const ANY_USER = 'arn:aws:iam::{account}:user/cloudgraph-probe';
const PLAIN = { 'iam:PermissionsBoundary': null };

/**
 * Two ways to control IAM. Each needs one permission from the first list, to hand out permissions, and one from the
 * second, to use the identity that receives them. A guardrail that takes away one entry leaves the others.
 */
const IAM_CONTROL: Probe[][][] = [
  [
    [['iam:AttachRolePolicy', ANY_ROLE, { ...PLAIN, 'iam:PolicyARN': ADMIN_POLICY }], ['iam:PutRolePolicy', ANY_ROLE, PLAIN], ['iam:CreatePolicyVersion', 'arn:aws:iam::{account}:policy/cloudgraph-probe']],
    [['iam:PassRole', ANY_ROLE], ['iam:UpdateAssumeRolePolicy', ANY_ROLE, PLAIN]],
  ],
  [
    [['iam:AttachUserPolicy', ANY_USER, { ...PLAIN, 'iam:PolicyARN': ADMIN_POLICY }], ['iam:PutUserPolicy', ANY_USER, PLAIN], ['iam:CreatePolicyVersion', 'arn:aws:iam::{account}:policy/cloudgraph-probe']],
    [['iam:CreateAccessKey', ANY_USER], ['iam:CreateLoginProfile', ANY_USER], ['iam:UpdateLoginProfile', ANY_USER]],
  ],
];
/** Arbitrary data and compute. */
const POWERS: Probe[] = [
  ['s3:GetObject', 'arn:aws:s3:::cloudgraph-probe/object'],
  ['secretsmanager:GetSecretValue', 'arn:aws:secretsmanager:*:{account}:secret:cloudgraph-probe'],
  ['ec2:RunInstances', 'arn:aws:ec2:*:{account}:instance/cloudgraph-probe'],
  ['lambda:UpdateFunctionCode', 'arn:aws:lambda:*:{account}:function:cloudgraph-probe'],
];
const REQUIREMENT_EASE: Record<string, number> = {
  'aws:multifactorauthpresent': 0.55,
  'aws:multifactorauthage': 0.55,
  'aws:sourceip': 0.45,
  'aws:vpcsourceip': 0.45,
  'aws:sourcevpc': 0.45,
  'aws:sourcevpce': 0.45,
  'sts:externalid': 0.5,
};

const granted = (d: Decision): boolean => d.verdict !== 'deny';
/** Identity policies say yes, and some other control says no. */
const stoppedElsewhere = (d: Decision): boolean => d.identityGrants && d.blockedBy !== 'identity';
/** Unknown credentials count as present. */
const hasKeys = (p: Principal): boolean => p.kind !== 'user' || !p.credentials || p.credentials.accessKeys.length > 0;
const isServiceManaged = (p: Principal): boolean => p.serviceLinked || p.arn.includes(':role/aws-reserved/');

export class AttackEngine {
  readonly env: Environment;
  readonly auth: Authorizer;

  private readonly byAccount = new Map<string, Principal[]>();
  private readonly trustIndex = new Map<string, Principal[]>();
  private readonly policyUsers = new Map<string, { attached: number; bounded: number }>();
  private readonly groupMembers = new Map<string, Principal[]>();
  /** Policies with a Deny statement, by principal or group. */
  private readonly restrictions = new Map<string, { inline: string[]; managed: string[]; groups: string[] }>();
  /** Principals that a policy in another account names. */
  private readonly namedAbroad = new Set<string>();
  /** Patterns of principal names that some policy treats differently from others. */
  private readonly specialNames: string[];
  /** Tags of identities that some policy relies on, with the values it looks for. */
  private readonly trustedTags = new Map<string, Set<string>>();
  private readonly sensitive: Resource[];
  private readonly workloads = new Map<string, Resource[]>();
  private readonly sharedWorkloads: Resource[] = [];
  private readonly addresseeCache = new Map<Resource, Map<string, Addressees>>();
  private readonly resourcesByType = new Map<string, Resource[]>();
  private readonly secretsOf: Resource[];

  private readonly localCache = new Map<string, Moves>();
  private readonly crossCache = new Map<string, Move[]>();
  private readonly adminCache = new Map<string, AdminTest>();
  private readonly exitCache = new Map<string, Principal[]>();

  constructor(env: Environment, auth = new Authorizer(env)) {
    this.env = env;
    this.auth = auth;
    const push = <T>(map: Map<string, T[]>, key: string, value: T): void => {
      const list = map.get(key);
      if (list) list.push(value);
      else map.set(key, [value]);
    };
    const usersOf = (arn: string): { attached: number; bounded: number } => {
      let entry = this.policyUsers.get(arn);
      if (!entry) this.policyUsers.set(arn, (entry = { attached: 0, bounded: 0 }));
      return entry;
    };
    const denies = (list: readonly AttachedPolicy[]): string[] => list.filter((p) => compilePolicy(p).statements.some((s) => s.effect === 'Deny')).map((p) => p.ref.id);
    const denying = new Set([...env.managedPolicies.values()].filter((p) => JSON.stringify(p.versions.find((v) => v.id === p.defaultVersionId)?.document ?? '').includes('"Deny"')).map((p) => p.arn));
    for (const g of env.groups.values()) this.restrictions.set(g.arn, { inline: denies(g.inline), managed: g.attached.filter((a) => denying.has(a)), groups: [] });
    for (const p of env.principals.values()) {
      push(this.byAccount, p.accountId, p);
      for (const g of p.groups) push(this.groupMembers, g, p);
      const attached = new Set([...p.attached, ...p.groups.flatMap((g) => env.groups.get(g)?.attached ?? [])]);
      for (const arn of attached) usersOf(arn).attached++;
      if (p.boundary) usersOf(p.boundary).bounded++;
      for (const key of trustedKeys(p)) push(this.trustIndex, key, p);
      this.restrictions.set(p.arn, {
        inline: denies(p.inline),
        managed: p.attached.filter((a) => denying.has(a)),
        groups: p.groups.filter((g) => {
          const r = this.restrictions.get(g);
          return r !== undefined && r.inline.length + r.managed.length > 0;
        }),
      });
    }
    const resources = [...env.resources.values()];
    this.sensitive = resources.filter((r) => DATA_ACCESS[r.type] && (r.sensitivity === 'confidential' || r.sensitivity === 'restricted') && !isSharedWithEveryone(r));
    this.secretsOf = resources.filter((r) => DATA_ACCESS[r.type] && r.credentialsFor.length > 0);
    for (const r of resources) {
      push(this.resourcesByType, `${r.accountId}|${r.type}`, r);
      if (r.role) push(this.workloads, `${r.accountId}|${r.type}`, r);
      if (r.role && r.policy) this.sharedWorkloads.push(r);
    }

    const names = new Set<string>();
    const trust = (keys: readonly string[], values: readonly string[]): void => {
      for (const key of keys) {
        if (!key.startsWith(PRINCIPAL_TAG)) continue;
        const tag = key.slice(PRINCIPAL_TAG.length);
        const known = this.trustedTags.get(tag) ?? new Set<string>();
        this.trustedTags.set(tag, known);
        for (const v of values) if (!v.includes('${')) known.add(v.replaceAll('*', PROBE).replaceAll('?', 'x'));
      }
    };
    const scan = (policy: AttachedPolicy | null | undefined, home: string | null): void => {
      for (const s of policy ? compilePolicy(policy).statements : []) {
        for (const c of s.conditions) {
          trust([c.key], c.family === 'null' ? [] : c.values);
          trust(c.templates.flatMap((t) => t.keys), []);
          if (c.key === 'aws:principalarn') c.values.forEach((v) => names.add(v));
        }
        trust([...(s.resources ?? []), ...(s.notResources ?? [])].flatMap((t) => t.keys), []);
        if (home === null || s.effect !== 'Allow') continue;
        const named = [...(s.principals?.aws ?? []).map(asRole), ...s.conditions.filter((c) => c.key === 'aws:principalarn').flatMap((c) => c.values)];
        for (const arn of named) if (env.principals.has(arn) && accountOf(arn) !== home) this.namedAbroad.add(arn);
      }
    };
    for (const p of env.principals.values()) {
      scan(p.trust, p.accountId);
      for (const policy of p.inline) scan(policy, null);
    }
    for (const g of env.groups.values()) for (const policy of g.inline) scan(policy, null);
    for (const p of env.managedPolicies.values()) for (const v of p.versions) scan({ ref: { id: p.arn, name: p.name, kind: 'managed' }, document: v.document }, null);
    for (const a of env.accounts.values()) for (const level of [...a.scps, ...a.rcps]) for (const policy of level.policies) scan(policy, null);
    for (const r of resources) scan(r.policy, r.accountId);
    this.specialNames = [...names];
  }

  // ---------------------------------------------------------------- administrator test

  /**
   * A state is administrative when it controls IAM and can touch arbitrary data and compute in its account. Testing
   * capabilities rather than looking for "*:*" also recognizes administrators that are assembled from several
   * policies, and rejects ones that a boundary has hollowed out. What an SCP withholds from the whole account does
   * not count against them: an administrator of an account without Lambda is still its administrator.
   */
  admin(state: PrincipalState): AdminTest {
    const key = stateKey(state);
    const known = this.adminCache.get(key);
    if (known) return known;
    const result = this.testAdmin(state);
    this.adminCache.set(key, result);
    return result;
  }

  private testAdmin(state: PrincipalState): AdminTest {
    const subject: Subject = { type: 'principal', state };
    const ask = ([action, resource, context]: Probe): Decision => this.ask(subject, action, resource.replace('{account}', state.principal.accountId), context);
    /** The best answer, without asking further once there is a plain yes. */
    const best = (options: Probe[]): Decision => {
      let result: Decision | null = null;
      for (const option of options) {
        const d = ask(option);
        if (d.verdict === 'allow') return d;
        if (!result || (result.verdict === 'deny' && d.verdict === 'conditional')) result = d;
      }
      return result as Decision;
    };

    let checks: Decision[] | null = null;
    let failed: Decision | null = null;
    for (const needs of IAM_CONTROL) {
      const picked: Decision[] = [];
      for (const options of needs) {
        const d = best(options);
        if (!granted(d)) {
          failed ??= d;
          break;
        }
        picked.push(d);
      }
      if (picked.length < needs.length) continue;
      const plain = picked.every((d) => d.verdict === 'allow');
      if (!checks || plain) checks = picked;
      if (plain) break;
    }
    if (!checks) return { level: 'none', failed, checks: [], withheld: [], requirements: [] };

    const withheld: Decision[] = [];
    for (const power of POWERS) {
      const d = ask(power);
      if (granted(d)) checks.push(d);
      else if (d.blockedBy === 'scp' || d.blockedBy === 'rcp') withheld.push(d);
      else return { level: 'none', failed: d, checks: [], withheld: [], requirements: [] };
    }
    const requirements = [...new Map(checks.flatMap((d) => d.requirements).map((r) => [requirementKey(r), r])).values()];
    return { level: checks.some((d) => d.verdict === 'conditional') ? 'conditional' : 'full', failed: null, checks, withheld, requirements };
  }

  isAdmin(principal: Principal): AdminLevel {
    return this.admin(baseState(principal)).level;
  }

  /**
   * The state an attacker is in after stealing the credentials of a principal. A user without an MFA device
   * cannot produce an MFA session, unless the attacker can enroll one.
   */
  initialState(principal: Principal): PrincipalState {
    const state = baseState(principal);
    if (!principal.credentials || principal.credentials.mfa) return state;
    const enroll = this.ask({ type: 'principal', state: { ...state, mfaImpossible: true } }, 'iam:EnableMFADevice', principal.arn);
    return granted(enroll) ? state : { ...state, mfaImpossible: true };
  }

  private ask(subject: Subject, action: string, resource: string, context?: ContextInput, options: { open?: boolean; created?: boolean } = {}): Decision {
    const query: Query = { subject, action, resource };
    if (context) query.context = context;
    if (options.open) query.resourcePolicyOpen = true;
    if (options.created) query.created = true;
    return this.auth.decide(query);
  }

  // ---------------------------------------------------------------- exploration

  explore(start: Subject): Exploration {
    type Event =
      | { type: 'node'; key: string; subject: Subject; derivation: Derivation | null }
      | { type: 'change'; change: Change }
      | { type: 'read'; resource: string; from: Node; step: Step };

    const queue = new MinQueue<Event>();
    const nodes = new Map<string, Node>();
    const holders = new Map<string, Holder>();
    const spare = new Map<string, Derivation[]>();
    const cheapest = new Map<string, number>();
    /** Changes to one principal, and changes to whoever has a group or policy. */
    const personal = new Map<string, Change[]>();
    const shared: Change[] = [];
    const seenChanges = new Set<string>();
    const seenReads = new Set<string>();
    const administered = new Map<string, Node>();
    const paths: Path[] = [];

    const offer = (key: string, subject: Subject, cost: number, derivation: Derivation): void => {
      if (nodes.has(key) || (cheapest.get(key) ?? Infinity) <= cost) {
        const list = nodes.get(key)?.alternatives ?? spare.get(key);
        if (!list) spare.set(key, [derivation]);
        else if (list.length < MAX_ALTERNATIVES) list.push(derivation);
        if (nodes.has(key)) settle(derivation, nodes.get(key) as Node);
        return;
      }
      cheapest.set(key, cost);
      queue.push(cost, { type: 'node', key, subject, derivation });
    };
    const changesFor = (arn: string): Change[] => [...(personal.get(arn) ?? []), ...shared];
    const merge = (node: Node, change: Change): void => {
      const state = stateOf(node);
      const next = this.applies(change.scope, state) ? applyMutation(state, change.mutation) : null;
      if (!next) return;
      const derivation: Derivation = { type: 'merge', node, change };
      offer(stateKey(next), { type: 'principal', state: next }, costOf(stepsOf(derivation)), derivation);
    };
    /**
     * Changes to one principal could be combined in exponentially many ways. Changes that only add permissions are
     * accumulated in one chain instead, because having more of them never hurts. Each change is also tried alone.
     */
    const settle = (derivation: Derivation | null, node: Node): void => {
      if (derivation?.type !== 'merge') return;
      const holder = holders.get(stateOf(node).principal.arn);
      if (!holder || derivation.node !== holder.latest || !this.onlyAdds(stateOf(derivation.node), derivation.change.mutation)) return;
      holder.latest = node;
      for (const change of changesFor(stateOf(node).principal.arn)) {
        if (this.onlyAdds(stateOf(node), change.mutation) && this.applies(change.scope, stateOf(node)) && applyMutation(stateOf(node), change.mutation)) return merge(node, change);
      }
    };

    queue.push(0, { type: 'node', key: nodeKey(start), subject: start, derivation: null });
    for (let event = queue.pop(); event; event = queue.pop()) {
      const { cost, item } = event;

      if (item.type === 'read') {
        if (seenReads.has(item.resource)) continue;
        seenReads.add(item.resource);
        const steps = [...pathTo(item.from), item.step];
        paths.push({ start, goal: { type: 'data', resource: item.resource }, steps, likelihood: likelihoodOf(steps), alternatives: [], state: null });
        continue;
      }

      if (item.type === 'change') {
        const { change } = item;
        const { scope, mutation } = change;
        // An administrator can make every change already, except to get an MFA session.
        if (administered.has(scope.type === 'users-of' ? scope.id : accountOf(scope.id)) && !mutation.mfa) continue;
        const key = `${scope.type} ${scope.id} ${JSON.stringify(mutation)}`;
        if (seenChanges.has(key)) continue;
        seenChanges.add(key);
        if (scope.type === 'principal') {
          const list = personal.get(scope.id);
          if (list) list.push(change);
          else personal.set(scope.id, [change]);
        } else shared.push(change);
        const affected = scope.type === 'principal' ? [holders.get(scope.id)] : holders.values();
        for (const holder of affected) {
          if (!holder) continue;
          merge(holder.base, change);
          if (holder.latest !== holder.base) merge(holder.latest, change);
          for (const node of holder.others) if (!this.applies(scope, stateOf(holder.base))) merge(node, change);
        }
        continue;
      }

      const { key, subject, derivation } = item;
      const existing = nodes.get(key);
      if (existing) {
        if (derivation && existing.alternatives.length < MAX_ALTERNATIVES) existing.alternatives.push(derivation);
        settle(derivation, existing);
        continue;
      }
      if (subject.type === 'principal' && subject.state.mfaImpossible) {
        // Controlling the same principal with better credentials makes this state redundant.
        if (nodes.has(stateKey({ ...subject.state, mfaImpossible: false }))) continue;
      }
      const node: Node = { key, subject, cost, met: metBy(derivation), derivation, alternatives: spare.get(key) ?? [] };
      nodes.set(key, node);

      if (subject.type !== 'principal') {
        for (const move of this.externalMoves(subject)) enqueue(node, move);
        continue;
      }

      const { state } = subject;
      const { arn, accountId } = state.principal;
      const holder = holders.get(arn);
      if (!holder) {
        holders.set(arn, { base: node, latest: node, others: [] });
        for (const change of changesFor(arn)) merge(node, change);
      } else {
        for (const d of [derivation, ...node.alternatives]) settle(d, node);
        if (holder.latest !== node) {
          holder.others.push(node);
          for (const change of shared) if (!this.applies(change.scope, stateOf(holder.base))) merge(node, change);
        }
      }

      if (this.admin(state).level !== 'none') {
        if (!administered.has(accountId)) {
          administered.set(accountId, node);
          for (const exit of this.exits(accountId)) if (exit.arn !== arn) for (const move of this.takeover(state, exit)) enqueue(node, move);
        }
        for (const move of this.enrollMoves(state, [state.principal])) enqueue(node, move);
        for (const move of this.crossMoves(state)) enqueue(node, move);
        continue;
      }
      // Once the account is lost, only what leads out of it adds anything.
      if (!administered.has(accountId)) for (const move of this.localMoves(state).moves) enqueue(node, move);
      for (const move of this.crossMoves(state)) enqueue(node, move);
    }

    for (const [account, node] of administered) {
      const steps = pathTo(node);
      const { state } = node.subject as { state: PrincipalState };
      const { level, requirements } = this.admin(state);
      paths.push({
        start,
        goal: { type: 'admin', account, via: state.principal.arn, requirements: level === 'conditional' ? requirements.filter((r) => r.control !== 'caller') : [] },
        steps,
        likelihood: likelihoodOf(steps, level === 'conditional' ? requirements : []),
        alternatives: alternativeTechniques(node),
        state,
      });
    }
    return { start, nodes, paths };

    function enqueue(from: Node, { step, effect }: Move): void {
      // The common case in a large organization: another way to an identity that is already under control.
      const known = effect.type === 'control' ? nodes.get(effect.key) : undefined;
      if (known) {
        if (known.alternatives.length < MAX_ALTERNATIVES) known.alternatives.push({ type: 'move', from, step });
        return;
      }
      const open = step.requirements.length ? step.requirements.filter((r) => !from.met.has(requirementKey(r))) : step.requirements;
      const cost = from.cost - Math.log(step.ease * (open.length ? easeOf(open) : 1));
      switch (effect.type) {
        case 'control':
          return offer(effect.key, { type: 'principal', state: effect.state }, cost, { type: 'move', from, step });
        case 'mutate':
          return queue.push(cost, { type: 'change', change: { scope: effect.scope, mutation: effect.mutation, from, step } });
        case 'read':
          return queue.push(cost, { type: 'read', resource: effect.resource, from, step });
      }
    }
  }

  private applies(scope: Scope, state: PrincipalState): boolean {
    const { principal } = state;
    const inGroup = (g: string): boolean => !state.dropped.includes(g) && (principal.groups.includes(g) || state.extraGroups.includes(g));
    switch (scope.type) {
      case 'principal':
        return principal.arn === scope.id;
      case 'users-of':
        return principal.kind === 'user' && principal.accountId === scope.id;
      case 'group':
        return inGroup(scope.id);
      case 'boundary':
        return state.boundary === scope.id;
      case 'policy':
        return (
          !state.dropped.includes(scope.id) &&
          (principal.attached.includes(scope.id) ||
            state.extraPolicies.includes(scope.id) ||
            [...principal.groups, ...state.extraGroups].some((g) => inGroup(g) && this.env.groups.get(g)?.attached.includes(scope.id)))
        );
    }
  }

  /** Whether a change leaves everything the state could do before intact. */
  private onlyAdds(state: PrincipalState, m: Mutation): boolean {
    if (m.group && this.isRestricted(m.group)) return false;
    if (m.policy && this.auth.identityPolicies({ ...baseState(state.principal), extraPolicies: [m.policy] }).some((p) => p.ref.id === m.policy?.split('@')[0] && p.statements.some((s) => s.effect === 'Deny'))) return false;
    if (!m.drop || m.open || state.identityOpen) return true;
    const kept = new Set(this.auth.identityPolicies({ ...state, dropped: [...state.dropped, ...m.drop] }));
    return this.auth.identityPolicies(state).every((p) => kept.has(p) || p.statements.every((s) => s.effect === 'Deny'));
  }

  private isRestricted(id: string): boolean {
    const r = this.restrictions.get(id);
    return r !== undefined && r.inline.length + r.managed.length + r.groups.length > 0;
  }

  /** Principals of an account that hold access to other accounts, or are named there and could be given it. */
  private exits(account: string): Principal[] {
    let exits = this.exitCache.get(account);
    if (!exits) {
      exits = (this.byAccount.get(account) ?? []).filter((p) => !isServiceManaged(p) && (this.namedAbroad.has(p.arn) || this.crossMoves({ ...baseState(p), mfaImpossible: p.kind === 'user' }).length > 0));
      this.exitCache.set(account, exits);
    }
    return exits;
  }

  /** What an account administrator can turn an identity into, as far as that opens doors in other accounts. */
  private takeover(admin: PrincipalState, target: Principal): Move[] {
    const subject: Subject = { type: 'principal', state: admin };
    const kind = target.kind === 'user' ? 'User' : 'Role';
    const may = (action: string, context?: ContextInput): Decision | null => {
      const d = this.ask(subject, action, target.arn, context);
      return granted(d) ? d : null;
    };
    const entry = (target.kind === 'user' ? ['iam:CreateAccessKey', 'iam:CreateLoginProfile', 'iam:UpdateLoginProfile'] : ['iam:UpdateAssumeRolePolicy', 'iam:PassRole']).map((a) => may(a)).find((d) => d !== null);
    if (!entry) return [];

    const moves: Move[] = [];
    let reach = 0;
    const consider = (state: PrincipalState, checks: Decision[]): void => {
      const now = this.crossMoves(state).length;
      if (now <= reach) return;
      reach = now;
      moves.push(control(this.step('admin-takeover', subject, target.arn, [entry, ...checks], `Control of ${target.name}`), state));
    };
    const plain: PrincipalState = { ...baseState(target), mfaImpossible: target.kind === 'user' };
    consider(plain, []);
    const enroll = target.kind === 'user' ? may('iam:EnableMFADevice') : null;
    if (enroll) consider({ ...plain, mfaImpossible: false }, [enroll]);
    const put = may(`iam:Put${kind}Policy`);
    if (put) {
      const uncap = target.boundary ? may(`iam:Delete${kind}PermissionsBoundary`) : null;
      const strongest: PrincipalState = { ...plain, identityOpen: true, dropped: this.restrictions.get(target.arn)?.inline ?? [], mfaImpossible: plain.mfaImpossible && !enroll, boundary: uncap ? null : target.boundary };
      consider(strongest, [put, uncap, enroll].filter((d) => d !== null));
    }
    return moves;
  }

  private step(
    technique: TechniqueId,
    subject: Subject,
    target: string,
    checks: Decision[],
    gain: string,
    options: { sanctioned?: boolean; ease?: number } = {},
  ): Step {
    const requirements: Requirement[] = [];
    for (const r of checks.flatMap((c) => c.requirements)) {
      if (r.control !== 'caller' && !requirements.some((x) => x.key === r.key && x.value === r.value)) requirements.push(r);
    }
    const unresolved = checks.some((c) => !c.exhaustive);
    const ease = (options.ease ?? TECHNIQUES[technique].ease) * (unresolved ? 0.5 : 1);
    return { technique, actor: subjectId(subject), target, checks, gain, sanctioned: options.sanctioned ?? false, requirements, ease };
  }

  // ---------------------------------------------------------------- moves inside the account

  localMoves(state: PrincipalState): Moves {
    const key = stateKey(state);
    let result = this.localCache.get(key);
    if (!result) {
      result = { moves: [], blocked: [] };
      this.localCache.set(key, result);
      this.identityMoves(state, result);
      this.credentialMoves(state, result);
      this.assumeMoves(state, result, (r) => r.accountId === state.principal.accountId);
      this.passRoleMoves(state, result);
      this.hijackMoves(state, result, false);
      this.dataMoves(state, result.moves, (r) => r.accountId === state.principal.accountId);
    }
    return result;
  }

  /** Everything a principal can do in one step, for drawing the graph and for tests. */
  moves(state: PrincipalState): Step[] {
    const local = this.admin(state).level === 'none' ? this.localMoves(state).moves : [];
    return [...local, ...this.crossMoves(state)].filter((m) => !m.latent).map((m) => m.step);
  }

  private crossMoves(state: PrincipalState): Move[] {
    const key = stateKey(state);
    let moves = this.crossCache.get(key);
    if (!moves) {
      this.crossCache.set(key, (moves = []));
      this.assumeMoves(state, { moves, blocked: [] }, (r) => r.accountId !== state.principal.accountId);
      this.hijackMoves(state, { moves, blocked: [] }, true);
      this.dataMoves(state, moves, (r) => r.accountId !== state.principal.accountId);
    }
    return moves;
  }

  /** Cheap pre-check: could any identity statement allow this action at all? */
  mayAllow(state: PrincipalState, action: string): boolean {
    if (state.identityOpen) return true;
    const lower = action.toLowerCase();
    return this.auth.identityPolicies(state).some((p) => p.forAction(lower).some((s) => s.effect === 'Allow'));
  }

  /** Changing permissions: policies, groups, versions, boundaries and tags. */
  private identityMoves(state: PrincipalState, out: Moves): void {
    const subject: Subject = { type: 'principal', state };
    const { principal } = state;
    const account = principal.accountId;
    const existing = (this.byAccount.get(account) ?? []).filter((p) => !isServiceManaged(p));
    const targets: Target[] = [...existing.map((p) => ({ principal: p })), ...this.createMoves(state, out.moves)];
    if (!this.env.principals.has(principal.arn)) targets.push({ principal, created: true });

    const attempt = (technique: TechniqueId, action: string, target: string, context?: ContextInput, created?: true): Decision | null => {
      const d = this.ask(subject, action, target, context, created ? { created } : {});
      if (granted(d)) return d;
      if (!created && stoppedElsewhere(d)) out.blocked.push({ technique, actor: principal.arn, target, decision: d });
      return null;
    };
    const mutate = (technique: TechniqueId, target: string, checks: Decision[], scope: Scope, mutation: Mutation, gain: string, options: { precondition?: Step['precondition']; latent?: boolean } = {}): void => {
      out.moves.push({
        step: { ...this.step(technique, subject, target, checks, gain), ...(options.precondition ? { precondition: options.precondition } : {}) },
        effect: { type: 'mutate', scope, mutation },
        ...(options.latent ? { latent: true } : {}),
      });
    };
    const own = (t: Target): Scope => ({ type: 'principal', id: t.principal.arn });
    /** The key describes the boundary of the target, which the evaluator knows only for principals that exist. */
    const context = (t: Target, more: ContextInput = {}): ContextInput => (t.created ? { ...more, 'iam:PermissionsBoundary': t.principal.boundary } : more);

    for (const kind of ['user', 'role'] as const) {
      const Kind = kind === 'user' ? 'User' : 'Role';
      const list = targets.filter((t) => t.principal.kind === kind);
      const [put, attach, remove, detach] = [`iam:Put${Kind}Policy`, `iam:Attach${Kind}Policy`, `iam:Delete${Kind}Policy`, `iam:Detach${Kind}Policy`];
      if (this.mayAllow(state, put)) {
        for (const t of list) {
          const d = attempt(`put-${kind}-policy`, put, t.principal.arn, context(t), t.created);
          // Writing an inline policy under an existing name replaces it, and with it any Deny inside.
          if (d) mutate(`put-${kind}-policy`, t.principal.arn, [d], own(t), { open: true, ...dropping(this.restrictions.get(t.principal.arn)?.inline) }, `Any permission for ${this.label(t)}`);
        }
      }
      if (this.mayAllow(state, attach)) {
        for (const t of list) {
          this.attachMoves(state, (policy) => attempt(`attach-${kind}-policy`, attach, t.principal.arn, context(t, policy), t.created), { subject, action: attach, resource: t.principal.arn, context: context(t), ...(t.created ? { created: true } : {}) }, (checks, mutation, gain) =>
            mutate(`attach-${kind}-policy`, t.principal.arn, checks, own(t), mutation, gain ?? `Any permission for ${this.label(t)}`));
        }
      }
      for (const t of list) {
        const r = this.restrictions.get(t.principal.arn);
        for (const id of r?.inline ?? []) this.undoDeny(state, remove, t.principal.arn, {}, (d) => mutate('remove-deny', t.principal.arn, [d], own(t), { drop: [id] }, `${this.label(t)} without the Deny in ${shortName(id)}`, { latent: true }));
        for (const id of r?.managed ?? []) this.undoDeny(state, detach, t.principal.arn, { 'iam:PolicyARN': id }, (d) => mutate('remove-deny', t.principal.arn, [d], own(t), { drop: [id] }, `${this.label(t)} without the Deny in ${shortName(id)}`, { latent: true }));
        for (const id of r?.groups ?? []) this.undoDeny(state, 'iam:RemoveUserFromGroup', id, {}, (d) => mutate('remove-deny', id, [d], own(t), { drop: [id] }, `${this.label(t)} outside group ${shortName(id)}`, { latent: true }));
        const tags = this.tagsFor(state, `iam:Tag${Kind}`, t, context(t));
        if (tags.checks[0]) mutate('tag-principal', t.principal.arn, [tags.checks[0]], own(t), { tags: tags.keys }, `${tags.keys.length > 1 ? 'Tags' : 'Tag'} ${tags.keys.join(', ')} on ${this.label(t)}`, { latent: true });
        const boundary = t.principal.boundary;
        if (!boundary) continue;
        for (const [action, extra] of [[`iam:Delete${Kind}PermissionsBoundary`, {}], [`iam:Put${Kind}PermissionsBoundary`, { 'iam:PermissionsBoundary': ADMIN_POLICY }]] as [string, ContextInput][]) {
          const d = this.mayAllow(state, action) ? attempt('remove-boundary', action, t.principal.arn, { ...context(t), ...extra }, t.created) : null;
          if (!d) continue;
          mutate('remove-boundary', t.principal.arn, [d], own(t), { boundary: null }, `${this.label(t)} without its permissions boundary`);
          break;
        }
      }
    }

    for (const g of this.env.groups.values()) {
      if (g.accountId !== account) continue;
      const scope: Scope = { type: 'group', id: g.arn };
      const latent = !this.groupMembers.get(g.arn)?.length;
      const everyone = `Any permission for every member of ${g.name}`;
      const r = this.restrictions.get(g.arn);
      if (this.mayAllow(state, 'iam:PutGroupPolicy')) {
        const d = attempt('put-group-policy', 'iam:PutGroupPolicy', g.arn);
        if (d) mutate('put-group-policy', g.arn, [d], scope, { open: true, ...dropping(r?.inline) }, everyone, { latent });
      }
      if (this.mayAllow(state, 'iam:AttachGroupPolicy')) {
        this.attachMoves(state, (policy) => attempt('attach-group-policy', 'iam:AttachGroupPolicy', g.arn, policy), { subject, action: 'iam:AttachGroupPolicy', resource: g.arn }, (checks, mutation, gain) =>
          mutate('attach-group-policy', g.arn, checks, scope, mutation, gain ?? everyone, { latent }));
      }
      for (const id of r?.inline ?? []) this.undoDeny(state, 'iam:DeleteGroupPolicy', g.arn, {}, (d) => mutate('remove-deny', g.arn, [d], scope, { drop: [id] }, `${g.name} without the Deny in ${shortName(id)}`, { latent: true }));
      for (const id of r?.managed ?? []) this.undoDeny(state, 'iam:DetachGroupPolicy', g.arn, { 'iam:PolicyARN': id }, (d) => mutate('remove-deny', g.arn, [d], scope, { drop: [id] }, `${g.name} without the Deny in ${shortName(id)}`, { latent: true }));
      if (this.mayAllow(state, 'iam:AddUserToGroup')) {
        const d = attempt('add-user-to-group', 'iam:AddUserToGroup', g.arn);
        if (d) mutate('add-user-to-group', g.arn, [d], { type: 'users-of', id: account }, { group: g.arn }, `Permissions of group ${g.name}`, { latent: principal.groups.includes(g.arn) || g.inline.length + g.attached.length === 0 });
      }
    }

    if (this.mayAllow(state, 'iam:CreatePolicyVersion') || this.mayAllow(state, 'iam:SetDefaultPolicyVersion')) {
      for (const policy of this.env.managedPolicies.values()) {
        const { arn, name } = policy;
        if (policy.awsManaged || accountOf(arn) !== account) continue;
        const used = this.policyUsers.get(arn);
        const attached: Scope = { type: 'policy', id: arn };
        const bounded: Scope = { type: 'boundary', id: arn };
        if (this.mayAllow(state, 'iam:CreatePolicyVersion')) {
          const d = attempt('create-policy-version', 'iam:CreatePolicyVersion', arn);
          if (d) {
            mutate('create-policy-version', arn, [d], attached, { open: true, drop: [arn] }, `Any permission for whoever has ${name}`, { latent: !used?.attached });
            mutate('create-policy-version', arn, [d], bounded, { boundary: null }, `No effective boundary where ${name} is the boundary`, { latent: !used?.bounded });
          }
        }
        const others = policy.versions.filter((v) => v.id !== policy.defaultVersionId);
        const d = others.length && this.mayAllow(state, 'iam:SetDefaultPolicyVersion') ? attempt('set-default-policy-version', 'iam:SetDefaultPolicyVersion', arn) : null;
        for (const v of d ? others : []) {
          const precondition = (env: Environment): boolean => env.managedPolicies.get(arn)?.versions.some((x) => x.id === v.id) ?? false;
          mutate('set-default-policy-version', arn, [d as Decision], attached, { policy: `${arn}@${v.id}`, drop: [arn] }, `Permissions of ${name} ${v.id}`, { precondition, latent: !used?.attached });
          mutate('set-default-policy-version', arn, [d as Decision], bounded, { boundary: `${arn}@${v.id}` }, `Boundary ${name} reverts to ${v.id}`, { precondition, latent: !used?.bounded });
        }
      }
    }
    out.moves.push(...this.enrollMoves(state, existing));
  }

  /** The tags that policies rely on and that may be given any of the values they look for. */
  private tagsFor(state: PrincipalState, action: string, target: Target, context: ContextInput): { keys: string[]; checks: Decision[] } {
    const result: { keys: string[]; checks: Decision[] } = { keys: [], checks: [] };
    if (!this.trustedTags.size || !this.mayAllow(state, action)) return result;
    for (const [key, values] of this.trustedTags) {
      const decisions = [...(values.size ? values : [PROBE])].map((value) =>
        this.ask({ type: 'principal', state }, action, target.principal.arn, { ...context, [`aws:RequestTag/${key}`]: value, 'aws:TagKeys': [key] }, target.created ? { created: true } : {}));
      if (!decisions.every(granted)) continue;
      result.keys.push(key);
      result.checks.push(decisions[0] as Decision);
    }
    result.keys.sort();
    return result;
  }

  /** Lifting a Deny: deleting or detaching the policy it is in, or leaving the group that carries it. */
  private undoDeny(state: PrincipalState, action: string, target: string, context: ContextInput, then: (d: Decision) => void): void {
    if (!this.mayAllow(state, action)) return;
    const d = this.ask({ type: 'principal', state }, action, target, context);
    if (granted(d)) then(d);
  }

  /** Registering an MFA device. Whoever holds a key can use a device of their own to get a session with MFA. */
  private enrollMoves(state: PrincipalState, targets: readonly Principal[]): Move[] {
    if (!this.mayAllow(state, 'iam:EnableMFADevice')) return [];
    const subject: Subject = { type: 'principal', state };
    return targets.flatMap((t): Move[] => {
      const d = t.kind === 'user' ? this.ask(subject, 'iam:EnableMFADevice', t.arn) : null;
      if (!d || !granted(d)) return [];
      return [{ step: this.step('enroll-mfa', subject, t.arn, [d], `Sessions of ${t.name} that pass an MFA check`), effect: { type: 'mutate', scope: { type: 'principal', id: t.arn }, mutation: { mfa: true } }, latent: true }];
    });
  }

  private label({ principal, created }: Target): string {
    return created ? `the new ${principal.kind}` : principal.name;
  }

  /** `query` asks for the attachment of an unspecified policy; `attempt` asks for a particular one. */
  private attachMoves(state: PrincipalState, attempt: (policy: ContextInput) => Decision | null, query: Query, add: (checks: Decision[], mutation: Mutation, gain?: string) => void): void {
    const admin = attempt({ 'iam:PolicyARN': ADMIN_POLICY });
    if (admin) return add([admin], { open: true });
    if (!granted(this.auth.decide(query))) return;

    // The policies that may be attached are restricted. Can the attacker author one that qualifies?
    const account = state.principal.accountId;
    const attach = (arn: string): Decision => this.auth.decide({ ...query, context: { ...query.context, 'iam:PolicyARN': arn } });
    if (this.mayAllow(state, 'iam:CreatePolicy')) {
      for (const arn of [`arn:aws:iam::${account}:policy/cloudgraph-probe`, ...this.auth.choices(query, 'iam:policyarn')]) {
        if (accountOf(arn) !== account || this.env.managedPolicies.has(arn)) continue;
        const custom = attach(arn);
        const create = granted(custom) ? this.ask(query.subject, 'iam:CreatePolicy', arn, undefined, { created: true }) : null;
        if (create && granted(create)) return add([create, custom], { open: true });
      }
    }
    const choices = [...AWS_POLICIES.values()].filter((p) => !this.env.managedPolicies.has(p.arn));
    choices.push(...[...this.env.managedPolicies.values()].filter((p) => p.awsManaged || accountOf(p.arn) === account));
    const usable = choices.map((policy) => ({ policy, decision: attach(policy.arn) })).filter((c) => granted(c.decision));
    const strength = usable.length > MAX_POLICY_CHOICES ? new Map(usable.map(({ policy }) => [policy, breadth(policy)])) : null;
    if (strength) usable.sort((a, b) => (strength.get(b.policy) as number) - (strength.get(a.policy) as number));
    for (const { policy, decision } of usable.slice(0, MAX_POLICY_CHOICES)) add([decision], { policy: policy.arn }, `Permissions of ${policy.name}`);
  }

  /**
   * Creating a role or user that the attacker can then use. It starts without permissions; giving it some is a separate
   * step, by the same techniques as for any other principal. The name is chosen so that the policies allow both.
   */
  private createMoves(state: PrincipalState, moves: Move[]): Target[] {
    const subject: Subject = { type: 'principal', state };
    const { accountId } = state.principal;
    const result: Target[] = [];
    for (const [kind, use, grants] of [
      ['role', ['sts:AssumeRole'], ['iam:PutRolePolicy', 'iam:AttachRolePolicy']],
      ['user', ['iam:CreateAccessKey', 'iam:CreateLoginProfile'], ['iam:PutUserPolicy', 'iam:AttachUserPolicy', 'iam:AddUserToGroup']],
    ] as const) {
      const create = kind === 'role' ? 'iam:CreateRole' : 'iam:CreateUser';
      const ways = grants.filter((a) => this.mayAllow(state, a));
      if (!ways.length || !this.mayAllow(state, create)) continue;
      const shape = `arn:aws:iam::${accountId}:${kind}/*`;
      const special = this.specialNames.flatMap((name) => {
        const both = intersect(parsePattern(shape, 'arn'), parsePattern(name, 'arn'));
        const arn = both && sample(both, 'cloudgraph-probe');
        return arn && !this.env.principals.has(arn) ? [arn] : [];
      });
      let ordinary = false;
      let made = 0;
      for (const arn of new Set([...this.auth.namesFor(subject, shape, [create, ...use, ...ways]), ...special])) {
        if (made >= MAX_NEW_PRINCIPALS || (ordinary && !special.includes(arn))) continue;
        const target = this.create(state, create, kind, arn);
        if (!target) continue;
        const used = use.map((action) => this.ask(subject, action, arn, undefined, { created: true, open: action === 'sts:AssumeRole' })).find(granted);
        if (!used) continue;
        const empowered = ways.some((action) => action === 'iam:AddUserToGroup' || granted(this.ask(subject, action, arn, { 'iam:PermissionsBoundary': target.principal.boundary }, { created: true })));
        if (!empowered) continue;
        ordinary ||= !special.includes(arn);
        made++;
        const { principal, checks } = target;
        moves.push(control(
          this.step('create-principal', subject, arn, [...checks, used], principal.boundary ? `A new ${kind}, capped by ${shortName(principal.boundary)}` : `A new ${kind}`),
          { ...baseState(principal), mfaImpossible: kind === 'user' },
        ));
        result.push({ principal, created: true });
      }
    }
    return result;
  }

  private create(state: PrincipalState, action: string, kind: 'role' | 'user', arn: string): { principal: Principal; checks: Decision[] } | null {
    const subject: Subject = { type: 'principal', state };
    const { accountId } = state.principal;
    const make = (boundary: string | null): Principal => ({
      arn, kind, name: shortName(arn), accountId, tags: {}, inline: [], attached: [], groups: [],
      boundary, trust: null, serviceLinked: false, credentials: null, lastUsedAt: null,
    });
    const ask = (boundary: string | null): Decision => this.ask(subject, action, arn, { 'iam:PermissionsBoundary': boundary }, { created: true });
    const free = ask(null);
    if (granted(free)) return { principal: make(null), checks: [free] };

    // New principals must carry a boundary. One that allows everything, or that the attacker writes, is none.
    const query: Query = { subject, action, resource: arn, created: true };
    const required = this.auth.choices(query, 'iam:permissionsboundary');
    if (!required.length) return null;
    let capped: { principal: Principal; checks: Decision[] } | null = null;
    const existing = [...this.env.managedPolicies.values()].filter((p) => p.awsManaged || accountOf(p.arn) === accountId).map((p) => p.arn);
    for (const boundary of new Set([ADMIN_POLICY, ...required, ...existing])) {
      const d = ask(boundary);
      if (!granted(d)) continue;
      if (this.env.managedPolicies.has(boundary) || AWS_POLICIES.has(boundary)) {
        const candidate = { principal: make(boundary), checks: [d] };
        const loose = this.admin({ ...baseState(candidate.principal), identityOpen: true }).level !== 'none';
        if (loose) return candidate;
        capped ??= candidate;
      } else if (accountOf(boundary) === accountId) {
        const write = this.ask(subject, 'iam:CreatePolicy', boundary, undefined, { created: true });
        if (granted(write)) return { principal: make(null), checks: [write, d] };
      }
    }
    return capped;
  }

  /** Obtaining credentials of other users, and rewriting who may assume a role. */
  private credentialMoves(state: PrincipalState, out: Moves): void {
    const subject: Subject = { type: 'principal', state };
    const { principal } = state;
    const block = (technique: TechniqueId, target: string, d: Decision): void => {
      if (stoppedElsewhere(d)) out.blocked.push({ technique, actor: principal.arn, target, decision: d });
    };
    const take = (technique: TechniqueId, target: Principal, checks: Decision[]): void => {
      out.moves.push(control(this.step(technique, subject, target.arn, checks, `Control of ${target.name}`), { ...baseState(target), mfaImpossible: target.kind === 'user' }));
    };
    for (const t of this.byAccount.get(principal.accountId) ?? []) {
      if (t.arn === principal.arn || isServiceManaged(t)) continue;
      if (t.kind === 'user') {
        if (this.mayAllow(state, 'iam:CreateAccessKey')) {
          const checks = [this.ask(subject, 'iam:CreateAccessKey', t.arn)];
          // IAM allows two keys per user, so a full slot has to be freed first.
          if ((t.credentials?.accessKeys.length ?? 0) >= 2) checks.push(this.ask(subject, 'iam:DeleteAccessKey', t.arn));
          if (checks.every(granted)) take('create-access-key', t, checks);
          else block('create-access-key', t.arn, checks.find((c) => !granted(c)) as Decision);
        }
        // Without a credential report it is unknown whether there is a password to replace, so either call counts.
        const actions = t.credentials ? [t.credentials.console ? 'iam:UpdateLoginProfile' : 'iam:CreateLoginProfile'] : ['iam:UpdateLoginProfile', 'iam:CreateLoginProfile'];
        const login = actions.filter((a) => this.mayAllow(state, a)).map((a) => this.ask(subject, a, t.arn)).find(granted);
        if (login) {
          const checks = [login];
          if (t.credentials?.mfa) checks.push(this.ask(subject, 'iam:DeactivateMFADevice', t.arn));
          if (checks.every(granted)) take('set-login-password', t, checks);
        }
      } else if (this.mayAllow(state, 'iam:UpdateAssumeRolePolicy')) {
        const d = this.ask(subject, 'iam:UpdateAssumeRolePolicy', t.arn);
        if (!granted(d)) {
          block('update-trust-policy', t.arn, d);
          continue;
        }
        const assume = this.ask(subject, 'sts:AssumeRole', t.arn, undefined, { open: true });
        if (granted(assume)) take('update-trust-policy', t, [d, assume]);
      }
    }
    for (const r of this.secretsOf) {
      const checks = this.readChecks(subject, r) ?? this.openChecks(subject, r);
      if (!checks) continue;
      for (const arn of r.credentialsFor) {
        const owner = this.env.principals.get(arn);
        if (!owner || arn === principal.arn || !hasKeys(owner)) continue;
        out.moves.push({
          step: {
            ...this.step('stored-credentials', subject, r.arn, checks, `Control of ${owner.name}, whose keys are stored in ${r.name}`),
            precondition: (env) => {
              const current = env.principals.get(arn);
              return current !== undefined && hasKeys(current);
            },
          },
          effect: controlOf({ ...baseState(owner), mfaImpossible: owner.kind === 'user' }),
        });
      }
    }
  }

  private assumeMoves(state: PrincipalState, out: Moves, include: (role: Principal) => boolean): void {
    const { principal } = state;
    const subject: Subject = { type: 'principal', state };
    const session = `session:${principal.accountId}:${principal.name}`;
    const candidates = new Set([principal.arn, session, principal.accountId, '*'].flatMap((k) => this.trustIndex.get(k) ?? []));
    for (const role of candidates) {
      if (role.arn === principal.arn || !include(role)) continue;
      const d = this.ask(subject, 'sts:AssumeRole', role.arn);
      if (!granted(d)) {
        // Only worth explaining when the role would have been a prize.
        if (stoppedElsewhere(d) && this.isAdmin(role) !== 'none') out.blocked.push({ technique: 'assume-role', actor: principal.arn, target: role.arn, decision: d });
        continue;
      }
      out.moves.push(control(this.step('assume-role', subject, role.arn, [d], `Control of ${role.name}`, { sanctioned: isExplicitTrust(d, principal, role) }), baseState(role)));
    }
  }

  private passRoleMoves(state: PrincipalState, out: Moves): void {
    if (!this.mayAllow(state, 'iam:PassRole')) return;
    const subject: Subject = { type: 'principal', state };
    const { accountId, arn } = state.principal;
    const orgId = this.env.accounts.get(accountId)?.orgPath ? this.env.orgId : null;
    for (const rule of PASS_ROLE_RULES) {
      const roles = (this.trustIndex.get(`service:${rule.service}`) ?? []).filter((r) => r.accountId === accountId && r.arn !== arn && !r.serviceLinked);
      if (!roles.length) continue;
      const compute = this.launchChecks(state, rule);
      if (!compute) continue;
      for (const role of roles) {
        const pass = this.ask(subject, 'iam:PassRole', role.arn, { 'iam:PassedToService': rule.passedTo ?? rule.service });
        if (!granted(pass)) {
          if (stoppedElsewhere(pass)) out.blocked.push({ technique: rule.technique, actor: arn, target: role.arn, decision: pass });
          continue;
        }
        const trusted = this.ask({ type: 'service', service: rule.service }, 'sts:AssumeRole', role.arn, { 'aws:SourceAccount': accountId, 'aws:SourceOrgID': orgId });
        if (!granted(trusted)) continue;
        out.moves.push(control(this.step(rule.technique, subject, role.arn, [pass, ...compute], `Code running as ${role.name}`), baseState(role)));
      }
    }
  }

  /** The calls that start new compute, all allowed for one and the same new resource. */
  private launchChecks(state: PrincipalState, rule: PassRoleRule): Decision[] | null {
    const subject: Subject = { type: 'principal', state };
    const { accountId } = state.principal;
    const existing = rule.on ? (this.resourcesByType.get(`${accountId}|${rule.on}`) ?? []).map((r) => r.arn) : null;
    if (existing && !existing.length) return null;
    const shape = rule.creates ?? (rule.calls[0] as Call)[1];
    const options = { created: !existing };
    for (const trigger of rule.trigger ?? [null]) {
      const calls = trigger ? [...rule.calls, trigger] : rule.calls;
      if (!calls.every(([action]) => this.mayAllow(state, action))) continue;
      const own = calls.filter(([, resource]) => resource === '@' || resource === shape).map(([action]) => action);
      for (const created of existing ?? this.auth.namesFor(subject, expand(shape, '*', accountId), own)) {
        const region = parseArn(created)?.region || '*';
        const checks: Decision[] = [];
        for (const [action, resource] of calls) {
          const d = this.ask(subject, action, resource === '@' || resource === shape ? created : expand(resource, region, accountId), undefined, options);
          if (!granted(d)) break;
          checks.push(d);
        }
        if (checks.length === calls.length) return checks;
      }
    }
    return null;
  }

  /** Taking over compute that already runs with a role. Across accounts this takes a resource policy that allows it. */
  private hijackMoves(state: PrincipalState, out: Moves, abroad: boolean): void {
    const subject: Subject = { type: 'principal', state };
    const { accountId, arn } = state.principal;
    for (const rule of HIJACK_RULES) {
      const byIdentity = rule.calls.every(([action]) => this.mayAllow(state, action));
      if (abroad && !byIdentity) continue;
      const candidates = abroad ? this.sharedWorkloads.filter((r) => r.type === rule.resourceType && r.accountId !== accountId) : (this.workloads.get(`${accountId}|${rule.resourceType}`) ?? []);
      for (const resource of candidates) {
        if (abroad && !rule.calls.every(([action, target]) => target === '@' && sharesAction(resource, action))) continue;
        if (!byIdentity && !rule.calls.every(([action, target]) => this.mayAllow(state, action) || (target === '@' && sharesAction(resource, action)))) continue;
        const role = this.env.principals.get(resource.role as string);
        if (!role || role.arn === arn) continue;
        const call = ([action, target]: Call): Decision => this.ask(subject, action, target === '@' ? resource.arn : expand(target, resource.region, accountId));
        const checks = rule.calls.map(call);
        const failed = checks.find((c) => !granted(c));
        if (failed) {
          if (stoppedElsewhere(failed)) out.blocked.push({ technique: rule.technique, actor: arn, target: resource.arn, decision: failed });
          continue;
        }
        const trigger = rule.trigger?.map(call).find(granted);
        if (trigger) checks.push(trigger);
        const ease = TECHNIQUES[rule.technique].ease * (rule.trigger && !trigger ? 0.75 : 1);
        out.moves.push(control(this.step(rule.technique, subject, resource.arn, checks, `Code running as ${role.name}`, { ease }), baseState(role)));
      }
    }
  }

  // ---------------------------------------------------------------- data

  /**
   * The decisions needed to read a resource, or null. Data encrypted with a customer managed key takes two
   * permissions: read access alone returns an error, so it is not treated as access. `opened` names the policies
   * that the attacker has rewritten in an earlier call.
   */
  readChecks(subject: Subject, resource: Resource, opened: { data?: boolean; key?: boolean } = {}): Decision[] | null {
    const access = DATA_ACCESS[resource.type];
    if (!access || this.closedToOutsiders(subject, resource)) return null;
    const target = access.resource.replace('@', resource.arn);
    const open = opened.data ?? false;
    let read: Decision | null = null;
    for (const action of access.read) {
      if (!this.couldReach(subject, action, resource, open)) continue;
      const d = this.ask(subject, action, target, undefined, { open });
      if (granted(d) && (!read || d.verdict === 'allow')) read = d;
      if (d.verdict === 'allow') break;
    }
    if (!read) return null;
    if (!resource.kmsKey) return [read];
    const decrypt = this.ask(subject, 'kms:Decrypt', resource.kmsKey, { 'kms:ViaService': `${access.via}.${resource.region}.amazonaws.com` }, { open: opened.key ?? false });
    return granted(decrypt) ? [read, decrypt] : null;
  }

  /** The decisions needed to read a resource after opening its policy, the policy of its key, or both. */
  openChecks(subject: Subject, resource: Resource): Decision[] | null {
    const account = subject.type === 'principal' ? subject.state.principal.accountId : null;
    const rewrite = DATA_ACCESS[resource.type]?.rewritePolicy;
    const data = rewrite && resource.accountId === account && this.couldReach(subject, rewrite, resource) ? this.ask(subject, rewrite, resource.arn) : null;
    const { kmsKey } = resource;
    const controls = kmsKey ? KEY_CONTROL.filter((action) => this.couldReach(subject, action, this.env.resources.get(kmsKey))) : [];
    const key = controls.map((action) => this.ask(subject, action, kmsKey as string, { 'kms:ViaService': null })).find(granted);
    if (!data && !key) return null;
    for (const opened of [data && granted(data) ? { data } : null, key ? { key } : null, data && granted(data) && key ? { data, key } : null]) {
      if (!opened) continue;
      const read = this.readChecks(subject, resource, { data: 'data' in opened, key: 'key' in opened });
      if (read) return [...Object.values(opened), ...read];
    }
    return null;
  }

  /**
   * Once a bucket policy is public, Block Public Access limits the bucket to its own account, including for the
   * accounts that the policy names.
   */
  closedToOutsiders(subject: Subject, resource: Resource): boolean {
    if (resource.type !== 's3:bucket' || !resource.blockPublicAccess || !resource.policy) return false;
    if (subject.type !== 'anonymous' && subject.type !== 'external') return false;
    return subject.type === 'anonymous' || compilePolicy(resource.policy).statements.some((s) => s.effect === 'Allow' && isPublicStatement(s));
  }

  /** Rules out most pairs of identity and resource without evaluating anything: no policy on either side mentions them. */
  couldReach(subject: Subject, action: string, resource: Resource | undefined, open = false): boolean {
    if (subject.type !== 'principal') return true;
    const { state } = subject;
    if (!resource) return this.mayAllow(state, action);
    const { any, arns, accounts } = this.addressees(resource, action);
    const named = open || any || arns.has(state.principal.arn);
    if (resource.accountId === state.principal.accountId) return named || this.mayAllow(state, action);
    return (named || accounts.has(state.principal.accountId)) && this.mayAllow(state, action);
  }

  /** Whom the policy of a resource allows an action. Conditions are left for the evaluator. */
  private addressees(resource: Resource, action: string): Addressees {
    let known = this.addresseeCache.get(resource);
    if (!known) this.addresseeCache.set(resource, (known = new Map()));
    let result = known.get(action);
    if (result) return result;
    result = { any: false, arns: new Set(), accounts: new Set() };
    for (const s of resource.policy ? compilePolicy(resource.policy).forAction(action.toLowerCase()) : []) {
      if (s.effect !== 'Allow') continue;
      if (!s.principals || s.principals.any) result.any = true;
      for (const value of s.principals?.aws ?? []) {
        const account = /^\d{12}$/.test(value) ? value : /^arn:[^:]+:iam::(\d{12}):root$/.exec(value)?.[1];
        if (account) result.accounts.add(account);
        else result.arns.add(asRole(value));
      }
    }
    known.set(action, result);
    return result;
  }

  private dataMoves(state: PrincipalState, moves: Move[], include: (resource: Resource) => boolean): void {
    const subject: Subject = { type: 'principal', state };
    for (const r of this.sensitive) {
      if (!include(r)) continue;
      const checks = this.readChecks(subject, r);
      if (checks) {
        moves.push({ step: this.step('read-data', subject, r.arn, checks, `Contents of ${r.name}`), effect: { type: 'read', resource: r.arn } });
        continue;
      }
      const after = this.openChecks(subject, r);
      if (after) moves.push({ step: this.step('rewrite-resource-policy', subject, r.arn, after, `Contents of ${r.name}`), effect: { type: 'read', resource: r.arn } });
    }
  }

  // ---------------------------------------------------------------- outsiders

  private externalMoves(subject: Exclude<Subject, { type: 'principal' }>): Move[] {
    const moves: Move[] = [];
    if (subject.type === 'external' || subject.type === 'federated') {
      const action = subject.type === 'external' ? 'sts:AssumeRole' : 'sts:AssumeRoleWithWebIdentity';
      const keys = subject.type === 'external' ? [`foreign:${subject.accountId}`, '*'] : [`federated:${subject.provider}`];
      for (const role of new Set(keys.flatMap((k) => this.trustIndex.get(k) ?? []))) {
        const d = this.ask(subject, action, role.arn);
        if (!granted(d)) continue;
        moves.push(control(this.step(subject.type === 'external' ? 'assume-role' : 'assume-role-web-identity', subject, role.arn, [d], `Control of ${role.name}`), baseState(role)));
      }
    }
    if (subject.type === 'anonymous' || subject.type === 'external') {
      for (const r of this.env.resources.values()) {
        if (!DATA_ACCESS[r.type] || !r.policy) continue;
        const checks = this.readChecks(subject, r);
        if (checks) moves.push({ step: this.step('read-data', subject, r.arn, checks, `Contents of ${r.name}`), effect: { type: 'read', resource: r.arn } });
      }
    }
    return moves;
  }
}

// -------------------------------------------------------------------- helpers

const controlOf = (state: PrincipalState): Effect => ({ type: 'control', state, key: stateKey(state) });
const control = (step: Step, state: PrincipalState): Move => ({ step, effect: controlOf(state) });
const stateOf = (node: Node): PrincipalState => (node.subject as { state: PrincipalState }).state;
const dropping = (ids: readonly string[] | undefined): Mutation => (ids?.length ? { drop: ids } : {});
const expand = (template: string, region: string, account: string): string => template.replaceAll('{region}', region).replaceAll('{account}', account);
/** The role behind an assumed-role session ARN; other ARNs are returned as they are. */
const asRole = (arn: string): string => arn.replace(/^(arn:[^:]+):sts::(\d{12}):assumed-role\/([^/]+)\/.*$/, '$1:iam::$2:role/$3');
/** How many documented actions a policy could allow, to compare policies by strength. */
const breadth = (policy: ManagedPolicy): number =>
  asArray(policy.versions.find((v) => v.id === policy.defaultVersionId)?.document.Statement).reduce(
    (n, s) => n + (s.Effect !== 'Allow' ? 0 : s.NotAction ? 10_000 : asArray(s.Action).reduce((m, a) => m + expandAction(a).length, 0)), 0);

/** Whether the resource policy allows somebody this action. */
const sharesAction = (resource: Resource, action: string): boolean =>
  resource.policy ? compilePolicy(resource.policy).forAction(action.toLowerCase()).some((s) => s.effect === 'Allow') : false;

const HARMLESS_KEYS = new Set(['aws:securetransport', 's3:tlsversion', 's3:signatureversion', 's3:authtype']);
const ORGANIZATION_KEYS = new Set([...HARMLESS_KEYS, 'aws:principalorgid', 'aws:principalorgpaths']);
/** A fixed value for one of these keeps S3 from treating a statement for everyone as public. */
const LIMITING_KEYS = new Set([
  'aws:principalorgid', 'aws:principalaccount', 'aws:principalarn', 'aws:sourceip', 'aws:sourcearn', 'aws:sourcevpc', 'aws:sourcevpce', 'aws:sourceowner', 'aws:sourceaccount',
  'aws:userid', 's3:dataaccesspointarn', 's3:dataaccesspointaccount',
]);
const isPublicStatement = (s: Statement): boolean =>
  s.principals?.any === true && !s.conditions.some((c) => LIMITING_KEYS.has(c.key) && !c.negated && !c.ifExists && !c.values.some((v) => /[*?]|\$\{/.test(v)));

/**
 * Whether a resource policy opens all of the data to every caller, or to every identity in the organization. Reaching
 * such data takes no attack, so it is not a goal. Public data has a rule of its own.
 */
export function isSharedWithEveryone(resource: Resource): boolean {
  const access = DATA_ACCESS[resource.type];
  if (!access || !resource.policy) return false;
  const policy = compilePolicy(resource.policy);
  const everything = parsePattern(access.resource.replace('@', resource.arn), 'arn');
  return access.read.some((action) => {
    const statements = policy.forAction(action.toLowerCase());
    if (statements.some((s) => s.effect === 'Deny' && !s.conditions.every((c) => HARMLESS_KEYS.has(c.key)))) return false;
    return statements.some((s) => s.effect === 'Allow' && s.principals?.any && s.conditions.every((c) => ORGANIZATION_KEYS.has(c.key)) && s.resources?.some((t) => t.fixed && covers(t.fixed, everything)));
  });
}

/** Keys under which a role appears in the trust index. */
function trustedKeys(role: Principal): Set<string> {
  const keys = new Set<string>();
  for (const s of role.trust ? asArray(role.trust.document.Statement) : []) {
    if (s.Effect !== 'Allow') continue;
    const p = s.Principal;
    if (p === undefined || p === '*') {
      keys.add('*'); // includes NotPrincipal, which allows everyone not listed
      continue;
    }
    for (const value of asArray(p['AWS'])) {
      const session = /^arn:aws:sts::(\d{12}):assumed-role\/([^/]+)\//.exec(value);
      const root = /^arn:aws:iam::(\d{12}):root$/.exec(value);
      keys.add(session ? `session:${session[1]}:${session[2]}` : root ? (root[1] as string) : value);
      const account = /^\d{12}$/.test(value) ? value : accountOf(value);
      if (account !== role.accountId) keys.add(`foreign:${account}`);
    }
    for (const value of asArray(p['Service'])) keys.add(`service:${regionless(value)}`);
    for (const value of asArray(p['Federated'])) keys.add(`federated:${value}`);
  }
  return keys;
}

/**
 * Whether somebody deliberately gave this principal this role: the trust policy names the principal, or it
 * delegates to the account and an identity policy names the role. Wildcards do not count as intent.
 */
function isExplicitTrust(decision: Decision, principal: Principal, role: Principal): boolean {
  return decision.grants.some(({ statement, layer }) => {
    if (layer === 'resource') {
      const element = statement.raw.Principal;
      return typeof element === 'object' && asArray(element['AWS']).includes(principal.arn);
    }
    return layer === 'identity' && asArray(statement.raw.Resource).includes(role.arn);
  });
}

export function applyMutation(state: PrincipalState, m: Mutation): PrincipalState | null {
  const next = { ...state };
  if (m.open) next.identityOpen = true;
  if (m.tags) next.openTags = [...new Set([...state.openTags, ...m.tags])].sort();
  if (m.mfa) next.mfaImpossible = false;
  const dropped = m.drop?.filter((id) => !state.dropped.includes(id)) ?? [];
  if (dropped.length) next.dropped = [...state.dropped, ...dropped].sort();
  if (m.boundary !== undefined && state.boundary !== null) next.boundary = m.boundary;
  if (!state.identityOpen) {
    if (m.policy && !state.extraPolicies.includes(m.policy) && !state.principal.attached.includes(m.policy)) {
      next.extraPolicies = [...state.extraPolicies, m.policy].sort();
    }
    if (m.group && !state.principal.groups.includes(m.group) && !state.extraGroups.includes(m.group)) next.extraGroups = [...state.extraGroups, m.group].sort();
  }
  return stateKey(next) === stateKey(state) ? null : next;
}

const nodeKey = (subject: Subject): string => (subject.type === 'principal' ? stateKey(subject.state) : subjectId(subject));

export function subjectId(subject: Subject): string {
  switch (subject.type) {
    case 'principal':
      return subject.state.principal.arn;
    case 'anonymous':
      return 'external:anonymous';
    case 'external':
      return `external:account:${subject.accountId}`;
    case 'service':
      return `service:${subject.service}`;
    case 'federated':
      return `external:federated:${subject.provider}`;
  }
}

export const requirementKey = (r: Requirement): string => `${r.key.toLowerCase()}=${r.value ?? ''}`;
export const requirementEase = (r: Requirement): number => (r.control === 'caller' ? 1 : (REQUIREMENT_EASE[r.key.toLowerCase()] ?? 0.5));

/** Likelihood of meeting a set of requirements, counting each one once. */
const easeOf = (requirements: readonly Requirement[]): number =>
  [...new Map(requirements.map((r) => [requirementKey(r), r])).values()].reduce((ease, r) => ease * requirementEase(r), 1);

function metBy(derivation: Derivation | null): ReadonlySet<string> {
  if (!derivation) return new Set();
  const [from, step, base] = derivation.type === 'move' ? [derivation.from, derivation.step, null] : [derivation.change.from, derivation.change.step, derivation.node];
  if (!step.requirements.length && !base) return from.met;
  return new Set([...from.met, ...step.requirements.map(requirementKey), ...(base?.met ?? [])]);
}

function stepsOf(derivation: Derivation): Step[] {
  if (derivation.type === 'move') return [...pathTo(derivation.from), derivation.step];
  const { change, node } = derivation;
  // Changes are listed in the order in which they were found possible, and a new identity has to exist first.
  const first = node.derivation?.type === 'merge' || (node.derivation?.type === 'move' && node.derivation.step.technique === 'create-principal');
  return [...new Set([...pathTo(change.from), ...(first ? [...pathTo(node), change.step] : [change.step, ...pathTo(node)])])];
}

/** The steps that lead to a node, each listed once and after everything it depends on. */
export const pathTo = (node: Node): Step[] => (node.derivation ? stepsOf(node.derivation) : []);

export const likelihoodOf = (steps: readonly Step[], extra: readonly Requirement[] = []): number =>
  steps.reduce((product, s) => product * s.ease, 1) * easeOf([...steps.flatMap((s) => s.requirements), ...extra]);
const costOf = (steps: readonly Step[]): number => -Math.log(likelihoodOf(steps));

function alternativeTechniques(node: Node): TechniqueId[] {
  const techniqueOf = (d: Derivation): TechniqueId => (d.type === 'move' ? d.step.technique : d.change.step.technique);
  const primary = node.derivation ? techniqueOf(node.derivation) : null;
  return [...new Set(node.alternatives.map(techniqueOf))].filter((t) => t !== primary);
}
