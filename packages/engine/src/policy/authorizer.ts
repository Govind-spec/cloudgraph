import type { Account, AttachedPolicy, Environment, Principal, Resource } from '../model/types.ts';
import { accountOf, concreteArn, parseArn } from './arn.ts';
import { AWS_POLICIES } from './aws-policies.ts';
import { candidateValues, evaluateConditions, type Predicate } from './conditions.ts';
import {
  ALWAYS_PRESENT,
  baselineValue,
  carriesKey,
  keyControl,
  normalizeContext,
  RequestContext,
  type ContextFacts,
  type ContextInput,
  type ContextValue,
  type KeyControl,
} from './context.ts';
import { CompiledPolicy, type PolicyDocument, type PolicyRef, type Statement } from './document.ts';
import { and, MAYBE, NO, not, or, YES, type Tri } from './logic.ts';
import { concatPatterns, covers, intersect, isLiteral, literalPattern, matches, parsePattern, parseShape, patternToString, sample, type Pattern } from './pattern.ts';
import { RCP_SERVICES } from './services.ts';
import { isVariable, resolveTemplate, type Template } from './template.ts';

/**
 * A principal together with everything an attacker has changed about it so far.
 * Evaluating requests for a *state* rather than a principal is what allows an attack path
 * to be replayed: after "attach AdministratorAccess to myself" the next question is asked
 * of the new state, and guardrails that still apply (boundary, SCPs, explicit denies) still count.
 */
export interface PrincipalState {
  principal: Principal;
  /** The attacker can add any statement to the identity policies. Deny statements in other policies stay. */
  identityOpen: boolean;
  /** Effective permissions boundary, or null. */
  boundary: string | null;
  /** Managed policies gained on top of the principal's own. */
  extraPolicies: readonly string[];
  extraGroups: readonly string[];
  /** Policies the attacker has replaced or removed, and groups left, by id. Their statements no longer apply. */
  dropped: readonly string[];
  /** Keys, in lower case, of the tags on the principal that the attacker decides about. */
  openTags: readonly string[];
  /** The credentials in use can never satisfy an MFA condition (for example a freshly minted access key). */
  mfaImpossible: boolean;
}

export function baseState(principal: Principal): PrincipalState {
  return {
    principal,
    identityOpen: false,
    boundary: principal.boundary,
    extraPolicies: [],
    extraGroups: [],
    dropped: [],
    openTags: [],
    mfaImpossible: false,
  };
}

export function stateKey(s: PrincipalState): string {
  let key = s.principal.arn;
  if (s.identityOpen) key += '|open';
  if (s.boundary !== s.principal.boundary) key += `|b=${s.boundary ?? ''}`;
  if (s.extraPolicies.length) key += `|p=${s.extraPolicies.join(',')}`;
  if (s.extraGroups.length) key += `|g=${s.extraGroups.join(',')}`;
  if (s.dropped.length) key += `|d=${s.dropped.join(',')}`;
  if (s.openTags.length) key += `|tags=${s.openTags.join()}`;
  if (s.mfaImpossible) key += '|nomfa';
  return key;
}

export type Subject =
  | { type: 'principal'; state: PrincipalState }
  /** An unauthenticated caller. */
  | { type: 'anonymous' }
  /** Whoever controls an AWS account outside the environment, acting as `arn` or as any principal they like. */
  | { type: 'external'; accountId: string; arn?: string }
  /** An AWS service acting on its own behalf, for example assuming an execution role. */
  | { type: 'service'; service: string }
  /** A web identity or SAML principal, described by the claims of its token. */
  | { type: 'federated'; provider: string; claims: ContextInput };

export interface Query {
  subject: Subject;
  action: string;
  /** An ARN, or an ARN pattern meaning "some resource of this shape". */
  resource: string;
  context?: ContextInput;
  /** The attacker has already rewritten the resource-based policy of the target. */
  resourcePolicyOpen?: boolean;
  /** The attacker creates the resource, and so decides which tags it carries. */
  created?: boolean;
}

export type Verdict = 'allow' | 'conditional' | 'deny';

export type DecisionCode =
  | 'ALLOWED'
  | 'EXPLICIT_DENY'
  | 'SCP_NO_ALLOW'
  | 'BOUNDARY_NO_ALLOW'
  | 'IDENTITY_NO_ALLOW'
  | 'RESOURCE_NO_ALLOW'
  | 'CONDITIONS_CONFLICT';

/** A condition key value the caller needs, beyond what any internet attacker has. */
export interface Requirement {
  key: string;
  value: string | null;
  control: KeyControl;
}

export type LayerName = 'scp' | 'rcp' | 'resource' | 'identity' | 'boundary';

export interface StatementHit {
  statement: Statement;
  layer: LayerName;
  /** Guardrail target (root, OU, account) for SCPs and RCPs. */
  target?: string;
}

export interface Decision {
  /** The question this is the answer to. */
  query: Query;
  verdict: Verdict;
  code: DecisionCode;
  action: string;
  /** The concrete resource that was evaluated. */
  resource: string;
  /** Allow statements that granted the access. */
  grants: StatementHit[];
  /** Deny statements, or the layer without an Allow, that blocked it. */
  blockers: StatementHit[];
  blockedBy: LayerName | null;
  /** Whether identity policies alone grant the request. A denial with this set is one that a simpler tool would miss. */
  identityGrants: boolean;
  requirements: Requirement[];
  /** False when the condition space was too large to search exhaustively. */
  exhaustive: boolean;
}

export interface LayerTrace {
  layer: LayerName | 'explicit-deny';
  title: string;
  outcome: 'pass' | 'fail' | 'conditional' | 'not-applicable';
  detail: string;
  statements: StatementHit[];
}

interface Candidate {
  hit: StatementHit;
  via?: Via;
}

/** How a resource-based policy statement refers to the subject. */
type Via = 'direct' | 'session' | 'role' | 'account';

/** Statements that can influence one request, before conditions are looked at. */
interface Prepared {
  resource: string;
  sameAccount: boolean;
  /** The service requires its resource policy to participate even within one account (role trust, KMS). */
  resourcePolicyMandatory: boolean;
  resourceDefaultDelegates: boolean;
  denies: Candidate[];
  scpLevels: { target: string; allows: Candidate[] }[];
  resourceAllows: Candidate[];
  identityAllows: Candidate[];
  boundaryAllows: Candidate[] | null;
  identityOpen: boolean;
  resourceOpen: boolean;
  query: Query;
  subject: Subject;
  context: RequestContext;
}

/** The outcome of one request, with the context that decided it. */
interface Resolution {
  prepared: Prepared;
  context: RequestContext;
  decision: Decision;
}

interface Outcome {
  verdict: Tri;
  deny: Tri;
  scp: Tri;
  resource: Tri;
  identity: Tri;
  boundary: Tri;
}

const TRUST_ACTIONS = new Set([
  'sts:assumerole',
  'sts:assumerolewithwebidentity',
  'sts:assumerolewithsaml',
  'sts:tagsession',
  'sts:setsourceidentity',
]);

/** Actions for which iam:PermissionsBoundary is the boundary being set by the request. */
const SETS_BOUNDARY = new Set([
  'iam:createuser',
  'iam:createrole',
  'iam:putuserpermissionsboundary',
  'iam:putrolepermissionsboundary',
]);

const WITNESS_BUDGET = 4096;
const MAX_REPRESENTATIVES = 512;
export const PROBE = 'cloudgraph-probe';
/** Names for resources that do not exist. More than one, because a Deny on `c*` should not hide everything else. */
const PROBES = [PROBE, 'zq0-probe', '7x-probe'];
const isInvented = (resource: string): boolean => resource.includes('*') || PROBES.some((p) => resource.includes(p));

export const PRINCIPAL_TAG = 'aws:principaltag/';
const RESOURCE_TAG = /^(?:aws|iam|ec2|secretsmanager|s3|ssm|ecs|rds):resourcetag\/(.+)$/;
/** What the owner of a foreign account decides about the principal it calls with. */
const FOREIGN_KEYS = /^aws:(?:principal(?:arn|type)|principaltag\/.*|username|userid|multifactorauth(?:present|age))$/;

/** One region per part of the world, to try where a policy names regions by pattern or by exclusion. */
const REGIONS = ['us-east-1', 'eu-west-1', 'ap-southeast-1', 'us-west-2', 'eu-central-1', 'ca-central-1', 'sa-east-1', 'af-south-1', 'me-south-1', 'il-central-1', 'ap-northeast-1'];

const compiled = new WeakMap<PolicyDocument, Map<string, CompiledPolicy>>();

/** Compiled policies are cached per document, so environments that share documents share the work. */
export function compilePolicy(policy: AttachedPolicy): CompiledPolicy {
  let byRef = compiled.get(policy.document);
  if (!byRef) compiled.set(policy.document, (byRef = new Map()));
  const key = `${policy.ref.kind}|${policy.ref.id}|${policy.ref.owner ?? ''}`;
  let result = byRef.get(key);
  if (!result) byRef.set(key, (result = new CompiledPolicy(policy.ref, policy.document)));
  return result;
}

export class Authorizer {
  readonly env: Environment;
  private readonly decisions = new Map<string, Decision>();
  private readonly identityCache = new Map<string, CompiledPolicy[]>();
  /** Number of evaluations that were not answered from the cache. */
  evaluations = 0;

  constructor(env: Environment) {
    this.env = env;
  }

  /** Decides a request. Results are memoized for the lifetime of the authorizer. */
  decide(query: Query): Decision {
    const key = queryKey(query);
    let decision = this.decisions.get(key);
    if (!decision) {
      decision = this.compute(query);
      this.decisions.set(key, decision);
    }
    return decision;
  }

  private compute(query: Query): Decision {
    const pattern = parseShape(query.resource);
    if (isLiteral(pattern) || query.resource === '*') return this.decideOne(query, query.resource);

    // "Is there some resource of this shape?" Try a representative of every region the policies carve
    // out of the pattern; between them they cover each combination of statements that can apply.
    let best: Decision | null = null;
    const { resources, complete } = this.representatives([query], pattern);
    for (const resource of resources) {
      const decision = this.decideOne(query, resource);
      if (decision.verdict === 'allow') return decision;
      if (!best || rank(decision) > rank(best)) best = decision;
    }
    const denial = best as Decision;
    if (complete || denial.verdict !== 'deny') return denial;
    const prepared = this.prepare(query, denial.resource);
    return this.allowed(query, prepared, prepared.context, [], false);
  }

  /**
   * Names for a resource that the caller is about to create and then use: `resource` is a pattern, and between them
   * the results cover every way in which the policies treat different names differently for the given actions.
   */
  namesFor(subject: Subject, resource: string, actions: readonly string[]): string[] {
    const pattern = parseShape(resource);
    if (isLiteral(pattern) || resource === '*') return [resource];
    return this.representatives(actions.map((action) => ({ subject, action, resource })), pattern).resources;
  }

  /**
   * Members of a pattern, one for each combination of statements that can apply to it. Statements in one layer are
   * alternatives, so only overlaps between layers matter: an identity policy with a boundary with an SCP.
   */
  private representatives(queries: readonly Query[], pattern: Pattern): { resources: string[]; complete: boolean } {
    const carved = new Map<string, Pattern>([[patternToString(pattern), pattern]]);
    const holes: Pattern[] = [];
    const regions: Predicate[] = [];
    let complete = true;
    for (const query of queries) {
      const action = query.action.toLowerCase();
      const context = this.context(query, query.resource);
      const resolve = (templates: readonly Template[] | null): Pattern[] => (templates ?? []).flatMap((t) => {
          const p = resolveTemplate(t, assumeProbe(context));
          return p && p !== 'unknown' ? [p] : [];
        });
      for (const layer of this.layersFor(query)) {
        const statements = layer.flatMap((p) => [...p.forAction(action)]);
        regions.push(...statements.flatMap((s) => s.conditions.filter((c) => c.key === 'aws:requestedregion')));
        holes.push(...statements.flatMap((s) => (s.effect === 'Deny' ? resolve(s.resources) : [])));
        const parts = [statements.flatMap((s) => (s.effect === 'Allow' ? resolve(s.resources) : [])), ...statements.map((s) => (s.effect === 'Deny' ? resolve(s.notResources) : []))];
        for (const part of parts) {
          for (const base of [...carved.values()]) {
            for (const p of part) {
              const overlap = intersect(base, p);
              if (!overlap || overlap === base) continue;
              if (carved.size >= MAX_REPRESENTATIVES) complete = false;
              else carved.set(patternToString(overlap), overlap);
            }
          }
        }
      }
    }

    const account = parseArn(patternToString(pattern))?.account ?? '';
    const owner = account.includes('*') ? '000000000000' : account;
    const resources = new Set<string>();
    for (const region of this.regionsFor(regions)) {
      for (const p of carved.values()) {
        const names = PROBES.map((fill) => concreteArn(p, region, owner, fill));
        resources.add(names[0] as string);
        const outside = names.find((name) => !holes.some((h) => matches(h, name)));
        if (outside) resources.add(outside);
      }
    }
    return { resources: [...resources], complete };
  }

  /** Regions the given conditions tell apart, the home region first. */
  private regionsFor(predicates: readonly Predicate[]): string[] {
    const patterns = [...new Set(predicates.flatMap((p) => p.templates))].flatMap((t) => (t.fixed ? [t.fixed] : []));
    if (!patterns.length) return [this.env.region];
    const named = patterns.filter(isLiteral).map(patternToString);
    const byTreatment = new Map<string, string>();
    for (const region of [this.env.region, ...named, ...REGIONS]) {
      const treatment = patterns.map((p) => (matches(p, region) ? '1' : '0')).join('');
      if (!byTreatment.has(treatment)) byTreatment.set(treatment, region);
    }
    return [...byTreatment.values()];
  }

  /** The policies that take part in a request, grouped by the layer they form. */
  private layersFor(query: Query): CompiledPolicy[][] {
    const { subject } = query;
    const layers: CompiledPolicy[][] = [];
    if (subject.type === 'principal') {
      layers.push(this.identityPolicies(subject.state));
      const boundary = this.boundaryPolicy(subject.state);
      if (boundary) layers.push([boundary]);
      for (const level of this.scpLevels(subject.state.principal)) layers.push(level.policies.map(compilePolicy));
    }
    const policy = this.resourcePolicy(query.action.toLowerCase(), query.resource);
    if (policy && !query.resourcePolicyOpen) layers.push([compilePolicy(policy)]);
    return layers;
  }

  private decideOne(query: Query, resource: string): Decision {
    this.evaluations++;
    return this.resolve(query, resource).decision;
  }

  private resolve(query: Query, resource: string): Resolution {
    const prepared = this.prepare(query, resource);
    const { context } = prepared;
    const outcome = combine(prepared, context);
    if (outcome.verdict === NO) return { prepared, context: this.baseline(prepared), decision: this.denied(query, prepared, outcome, context) };
    if (outcome.verdict === YES) return { prepared, context: this.baseline(prepared), decision: this.allowed(query, prepared, context, [], true) };

    const witness = this.findWitness(prepared);
    if (witness.context) {
      return { prepared, context: witness.context, decision: this.allowed(query, prepared, witness.context, witness.requirements, true) };
    }
    const baseline = this.baseline(prepared);
    if (!witness.exhausted) return { prepared, context: baseline, decision: this.allowed(query, prepared, context, [], false) };
    const concrete = combine(prepared, baseline);
    return { prepared, context: baseline, decision: { ...this.denied(query, prepared, concrete, baseline), code: 'CONDITIONS_CONFLICT' } };
  }

  /** Values of a condition key that the policies involved in a request tell apart. */
  choices(query: Query, key: string): string[] {
    const prepared = this.prepare(query, query.resource);
    const statements = this.unknownKeys(prepared).get(key);
    return statements ? this.valuesOf(key, statements, prepared) : [];
  }

  // ---------------------------------------------------------------- policy collection

  identityPolicies(state: PrincipalState): CompiledPolicy[] {
    const key = stateKey(state);
    let policies = this.identityCache.get(key);
    if (policies) return policies;
    policies = [];
    const { principal } = state;
    const attach = (arn: string): void => {
      if (state.dropped.includes(arn)) return;
      const managed = this.managed(arn);
      if (managed) policies?.push(managed);
    };
    const add = (list: readonly AttachedPolicy[]): void => {
      for (const p of list) if (!state.dropped.includes(p.ref.id)) policies?.push(compilePolicy(p));
    };
    add(principal.inline);
    principal.attached.forEach(attach);
    state.extraPolicies.forEach(attach);
    for (const arn of [...principal.groups, ...state.extraGroups]) {
      const group = this.env.groups.get(arn);
      if (!group || state.dropped.includes(arn)) continue;
      add(group.inline);
      group.attached.forEach(attach);
    }
    this.identityCache.set(key, policies);
    return policies;
  }

  private managed(arn: string, kind: 'managed' | 'boundary' = 'managed'): CompiledPolicy | null {
    const [policyArn, versionId] = arn.split('@') as [string, string | undefined];
    const policy = this.env.managedPolicies.get(policyArn) ?? AWS_POLICIES.get(policyArn);
    const version = policy?.versions.find((v) => v.id === (versionId ?? policy.defaultVersionId));
    if (!policy || !version) return null;
    const ref: PolicyRef = { id: policyArn, name: policy.name, kind };
    return compilePolicy({ ref, document: version.document });
  }

  private boundaryPolicy(state: PrincipalState): CompiledPolicy | null {
    return state.boundary ? this.managed(state.boundary, 'boundary') : null;
  }

  private scpLevels(principal: Principal): { target: string; policies: AttachedPolicy[] }[] {
    if (principal.serviceLinked) return [];
    const account = this.env.accounts.get(principal.accountId);
    return !account || account.isManagement ? [] : account.scps;
  }

  /** The resource-based policy that takes part in a request, if the resource is known. */
  private resourcePolicy(action: string, arn: string): AttachedPolicy | null | undefined {
    if (TRUST_ACTIONS.has(action)) return this.env.principals.get(arn)?.trust;
    if (action.startsWith('iam:') || action.startsWith('sts:')) return null;
    return this.resource(arn)?.policy;
  }

  resource(arn: string): Resource | undefined {
    const exact = this.env.resources.get(arn);
    if (exact) return exact;
    // Objects belong to their bucket; aliases, versions and streams belong to their parent.
    const slash = arn.indexOf('/');
    if (arn.startsWith('arn:aws:s3:::') && slash > 0) return this.env.resources.get(arn.slice(0, slash));
    const parsed = parseArn(arn);
    if (parsed?.service === 'lambda') return this.env.resources.get(arn.split(':').slice(0, 7).join(':'));
    return undefined;
  }

  // ---------------------------------------------------------------- request preparation

  private prepare(query: Query, resource: string): Prepared {
    const { subject } = query;
    const action = query.action.toLowerCase();
    const context = this.context(query, resource);
    const target = literalPattern(resource);
    const state = subject.type === 'principal' ? subject.state : null;

    const denies: Candidate[] = [];
    const collect = (
      policy: CompiledPolicy,
      layer: LayerName,
      allows: Candidate[] | null,
      extra?: { target?: string; principals?: boolean },
    ): void => {
      for (const statement of policy.forAction(action)) {
        if (statement.effect === 'Allow' && !allows) continue;
        if (resourceMatch(statement, target, context) === NO) continue;
        const hit: StatementHit = { statement, layer };
        if (extra?.target !== undefined) hit.target = extra.target;
        const candidate: Candidate = { hit };
        if (extra?.principals) {
          const via = principalMatch(statement, subject);
          if (!via) continue;
          candidate.via = via;
        }
        if (statement.effect === 'Deny') denies.push(candidate);
        else allows?.push(candidate);
      }
    };

    const identityAllows: Candidate[] = [];
    let boundaryAllows: Candidate[] | null = null;
    const scpLevels: Prepared['scpLevels'] = [];
    if (state) {
      for (const policy of this.identityPolicies(state)) collect(policy, 'identity', identityAllows);
      const boundary = this.boundaryPolicy(state);
      if (boundary) collect(boundary, 'boundary', (boundaryAllows = []));
      else if (state.boundary) boundaryAllows = []; // boundary set but its document is missing: fail closed
      for (const level of this.scpLevels(state.principal)) {
        const allows: Candidate[] = [];
        for (const p of level.policies) collect(compilePolicy(p), 'scp', allows, { target: level.target });
        scpLevels.push({ target: level.target, allows });
      }
    }

    const owner = this.ownerAccount(resource, subject);
    const service = action.slice(0, action.indexOf(':'));
    const account = this.env.accounts.get(owner);
    if (account && !account.isManagement && !state?.principal.serviceLinked && RCP_SERVICES.has(service)) {
      // RCPFullAWSAccess is always attached and cannot be detached, so only Deny statements matter.
      for (const level of account.rcps) {
        for (const p of level.policies) collect(compilePolicy(p), 'rcp', null, { target: level.target });
      }
    }

    const resourceAllows: Candidate[] = [];
    const resourcePolicy = this.resourcePolicy(action, resource);
    const sameAccount = subjectAccount(subject) === owner;
    if (resourcePolicy && !query.resourcePolicyOpen) {
      collect(compilePolicy(resourcePolicy), 'resource', resourceAllows, { principals: true });
    }

    return {
      resource,
      sameAccount,
      resourcePolicyMandatory: TRUST_ACTIONS.has(action) || (service === 'kms' && resource !== '*'),
      // A key whose policy was not collected is assumed to have the default policy, which delegates to IAM in its own account.
      resourceDefaultDelegates: service === 'kms' && resourcePolicy === undefined && sameAccount,
      denies,
      scpLevels,
      resourceAllows,
      identityAllows,
      boundaryAllows,
      identityOpen: state?.identityOpen ?? false,
      resourceOpen: query.resourcePolicyOpen ?? false,
      query,
      subject,
      context,
    };
  }

  private ownerAccount(resource: string, subject: Subject): string {
    if (resource === '*') return subjectAccount(subject);
    const explicit = accountOf(resource);
    if (/^\d{12}$/.test(explicit)) return explicit;
    return this.resource(resource)?.accountId ?? subjectAccount(subject);
  }

  // ---------------------------------------------------------------- request context

  private context(query: Query, resource: string): RequestContext {
    return new RequestContext(() => this.facts(query, resource));
  }

  private facts(query: Query, resource: string): ContextFacts {
    const { subject } = query;
    const known: [string, readonly string[] | null][] = [
      ['aws:currenttime', [this.env.asOf]],
      ['aws:epochtime', [String(Math.floor(Date.parse(this.env.asOf) / 1000))]],
      ['aws:securetransport', ['true']],
      ['aws:principalisawsservice', [String(subject.type === 'service')]],
      ['aws:viaawsservice', ['false']],
      ['kms:grantisforawsresource', ['false']],
      ['kms:calleraccount', subjectAccount(subject) ? [subjectAccount(subject)] : null],
    ];
    let principalTags: Record<string, string> | 'open' | null = null;
    let openTags: readonly string[] = [];

    if (subject.type === 'principal') {
      const { principal, mfaImpossible } = subject.state;
      const account = this.env.accounts.get(principal.accountId);
      openTags = subject.state.openTags;
      principalTags = principal.tags;
      known.push(
        ['aws:principalarn', [principal.arn]],
        ['aws:principalaccount', [principal.accountId]],
        ['aws:principaltype', [principal.kind === 'user' ? 'User' : 'AssumedRole']],
        ['aws:username', principal.kind === 'user' ? [principal.name] : null],
        ...this.orgKeys('principal', account),
      );
      if (principal.kind === 'user' && principal.uniqueId) known.push(['aws:userid', [principal.uniqueId]]);
      // The credentials that AssumeRole returns say nothing about MFA, however the caller signed in.
      if (mfaImpossible || principal.kind === 'role') known.push(['aws:multifactorauthpresent', null], ['aws:multifactorauthage', null]);
    } else if (subject.type === 'external') {
      principalTags = 'open';
      known.push(['aws:principalaccount', [subject.accountId]], ['aws:principalorgid', null], ['aws:principalorgpaths', null]);
      if (subject.arn) known.push(['aws:principalarn', [sessionRole(subject.arn)]]);
    } else if (subject.type === 'anonymous') {
      known.push(
        ['aws:principaltype', ['Anonymous']],
        ['aws:principalarn', null],
        ['aws:principalaccount', null],
        ['aws:principalorgid', null],
        ['aws:principalorgpaths', null],
        ['aws:username', null],
        ['aws:multifactorauthpresent', null],
      );
    } else if (subject.type === 'federated') {
      known.push(...normalizeContext(subject.claims));
    }

    const owner = this.env.accounts.get(this.ownerAccount(resource, subject));
    if (owner) known.push(['aws:resourceaccount', [owner.id]], ...this.orgKeys('resource', owner));
    const region = parseArn(resource)?.region;
    if (region && !region.includes('*')) known.push(['aws:requestedregion', [region]]);

    const targetPrincipal = this.env.principals.get(resource);
    const action = query.action.toLowerCase();
    if (targetPrincipal && !SETS_BOUNDARY.has(action) && carriesKey(action, 'iam:permissionsboundary')) {
      // On these actions iam:PermissionsBoundary describes the target, not a request parameter.
      known.push(['iam:permissionsboundary', targetPrincipal.boundary ? [targetPrincipal.boundary] : null]);
    }
    const target = targetPrincipal?.tags ?? this.resource(resource)?.tags ?? null;
    const claims = subject.type === 'federated' ? `${subject.provider.slice(subject.provider.indexOf('/') + 1).toLowerCase()}:` : null;
    known.push(...normalizeContext(query.context).filter(([key]) => carriesKey(action, key)));

    const fallback = (key: string): ContextValue => {
      if (!carriesKey(action, key)) return null;
      if (key.startsWith(PRINCIPAL_TAG)) {
        const tag = key.slice(PRINCIPAL_TAG.length);
        return principalTags === 'open' || openTags.includes(tag) ? undefined : principalTags && tagValue(principalTags, tag);
      }
      const resourceTag = RESOURCE_TAG.exec(key);
      if (resourceTag) {
        if (target) return tagValue(target, resourceTag[1] as string);
        return isInvented(resource) && !query.created ? null : undefined;
      }
      // A token carries the claims it was described with. Only the audience is up to whoever requests it.
      if (claims && key.startsWith(claims) && !key.endsWith(':aud')) return null;
      return undefined;
    };
    return { known, fallback };
  }

  private orgKeys(side: 'principal' | 'resource', account: Account | undefined): [string, readonly string[] | null][] {
    const { orgId } = this.env;
    const inOrg = orgId !== null && account !== undefined && account.orgPath !== null;
    return [
      [`aws:${side}orgid`, inOrg ? [orgId] : null],
      [`aws:${side}orgpaths`, inOrg ? [account.orgPath as string] : null],
    ];
  }

  // ---------------------------------------------------------------- witness search

  private unknownKeys(prepared: Prepared): Map<string, Statement[]> {
    const keys = new Map<string, Statement[]>();
    const visit = (candidates: Candidate[]): void => {
      for (const { hit } of candidates) {
        const { statement } = hit;
        const mentioned = [
          ...statement.conditions.flatMap((p) => [p.key, ...p.templates.flatMap((t) => t.keys)]),
          ...[...(statement.resources ?? []), ...(statement.notResources ?? [])].flatMap((t) => t.keys),
        ];
        for (const key of mentioned) {
          if (prepared.context.lookup(key) !== undefined) continue;
          const list = keys.get(key);
          if (list) list.push(statement);
          else keys.set(key, [statement]);
        }
      }
    };
    visit(prepared.denies);
    for (const level of prepared.scpLevels) visit(level.allows);
    visit(prepared.resourceAllows);
    visit(prepared.identityAllows);
    if (prepared.boundaryAllows) visit(prepared.boundaryAllows);
    return keys;
  }

  private baseline(prepared: Prepared): RequestContext {
    const entries = [...this.unknownKeys(prepared).keys()].map((key): [string, readonly string[] | null] => [key, this.baselineOf(key, prepared)]);
    return prepared.context.with(entries);
  }

  private baselineOf(key: string, { subject }: Prepared): readonly string[] | null {
    if (subject.type === 'external' && key === 'aws:principalarn') return [`arn:aws:iam::${subject.accountId}:role/external`];
    if (subject.type === 'external' && key === 'aws:principaltype') return ['AssumedRole'];
    return baselineValue(key, this.env.region);
  }

  /** Who decides a key depends on who is asking: an outsider picks the name and tags of the principal it calls with. */
  private controlOf(key: string, { query, subject }: Prepared): KeyControl {
    if (subject.type === 'external' && FOREIGN_KEYS.test(key)) return 'caller';
    if (subject.type === 'principal' && key.startsWith(PRINCIPAL_TAG) && subject.state.openTags.includes(key.slice(PRINCIPAL_TAG.length))) return 'caller';
    if (subject.type === 'federated' && key.endsWith(':aud')) return 'caller';
    if (query.created && RESOURCE_TAG.test(key)) return 'caller';
    return keyControl(key);
  }

  /** The values a key can have at all, where that is limited. */
  private domainOf(key: string, { resource, subject }: Prepared): Pattern[] | undefined {
    const patterns = (list: string[]): Pattern[] => list.map((p) => parsePattern(p, 'arn'));
    if (key === 'aws:principalarn' && subject.type === 'external') return patterns([`arn:aws:iam::${subject.accountId}:role/*`, `arn:aws:iam::${subject.accountId}:user/*`]);
    if (key === 'iam:policyarn' || key === 'iam:permissionsboundary') return patterns([`arn:aws:iam::${this.ownerAccount(resource, subject)}:policy/*`, 'arn:aws:iam::aws:policy/*']);
    return undefined;
  }

  /** Values worth trying for a key, given the statements that mention it in a condition or in a policy variable. */
  private valuesOf(key: string, statements: readonly Statement[], prepared: Prepared): string[] {
    const { context, resource } = prepared;
    const domain = this.domainOf(key, prepared);
    const conditions = [...new Set(statements)].flatMap((s) => s.conditions);
    const values = new Set(candidateValues(conditions.filter((p) => p.key === key), assumeProbe(context), domain));
    for (const probe of domain ? domain.map((d) => sample(d, PROBE)) : [PROBE]) values.add(probe);
    // `${aws:PrincipalTag/team}` compared with a known value, or inside the ARN of a known resource.
    for (const p of conditions) {
      if (p.templates.some((t) => t.keys.includes(key))) for (const v of context.lookup(p.key) ?? []) values.add(v);
    }
    for (const s of statements) {
      for (const t of [...(s.resources ?? []), ...(s.notResources ?? [])]) {
        const at = t.parts.findIndex((part) => isVariable(part) && part.key === key);
        const before = t.parts.slice(0, at);
        if (at < 1 || before.some(isVariable)) continue;
        const start = matchLength(before as Pattern[], resource);
        const value = start === null ? '' : (resource.slice(start).split(/[/:]/)[0] as string);
        if (value) values.add(value);
      }
    }
    return [...values];
  }

  /**
   * Looks for concrete values of the unknown keys under which the request is allowed, preferring
   * the fewest that an attacker does not control. This also settles contradictions that three-valued
   * logic alone cannot see (Allow only from network A, Deny unless from network B).
   */
  private findWitness(prepared: Prepared): {
    context: RequestContext | null;
    requirements: Requirement[];
    exhausted: boolean;
  } {
    interface Key {
      name: string;
      control: KeyControl;
      baseline: readonly string[] | null;
      candidates: (readonly string[] | null)[];
    }
    const keys: Key[] = [];
    for (const [name, statements] of this.unknownKeys(prepared)) {
      const baseline = this.baselineOf(name, prepared);
      const values = this.valuesOf(name, statements, prepared);
      const candidates: (readonly string[] | null)[] = values.map((v) => [v]);
      // Two "ForAnyValue" tests on one key may need two different values at once.
      if (values.length > 1 && statements.some((s) => s.conditions.some((p) => p.key === name && p.quantifier === 'any'))) candidates.push(values);
      if (baseline !== null && !ALWAYS_PRESENT.has(name)) candidates.push(null);
      keys.push({ name, control: this.controlOf(name, prepared), baseline, candidates });
    }

    const free = keys.filter((k) => k.control === 'caller');
    const costly = keys.filter((k) => k.control !== 'caller');
    let budget = WITNESS_BUDGET;
    let truncated = false;

    const assignments = function* (
      list: Key[],
      withBaseline: boolean,
      index = 0,
      picked: [string, readonly string[] | null][] = [],
    ): Generator<[string, readonly string[] | null][]> {
      const key = list[index];
      if (!key) {
        yield [...picked];
        return;
      }
      for (const value of withBaseline ? [key.baseline, ...key.candidates] : key.candidates) {
        picked.push([key.name, value]);
        yield* assignments(list, withBaseline, index + 1, picked);
        picked.pop();
      }
    };

    for (let size = 0; size <= costly.length; size++) {
      for (const subset of combinations(costly, size)) {
        const rest = costly.filter((k) => !subset.includes(k)).map((k): [string, readonly string[] | null] => [k.name, k.baseline]);
        for (const required of assignments(subset, false)) {
          for (const chosen of assignments(free, true)) {
            if (budget-- <= 0) {
              truncated = true;
              return { context: null, requirements: [], exhausted: false };
            }
            const context = prepared.context.with([...rest, ...required, ...chosen]);
            if (combine(prepared, context).verdict !== YES) continue;
            return this.minimize(prepared, context, keys, [...required, ...chosen]);
          }
        }
      }
    }
    return { context: null, requirements: [], exhausted: !truncated };
  }

  /** Drops every requirement the request does not actually need. */
  private minimize(
    prepared: Prepared,
    context: RequestContext,
    keys: { name: string; control: KeyControl; baseline: readonly string[] | null }[],
    picked: [string, readonly string[] | null][],
  ): { context: RequestContext; requirements: Requirement[]; exhausted: boolean } {
    let current = context;
    const requirements: Requirement[] = [];
    for (const [name, value] of picked) {
      const key = keys.find((k) => k.name === name) as (typeof keys)[number];
      if (String(value) === String(key.baseline)) continue;
      const relaxed = current.with([[name, key.baseline]]);
      if (combine(prepared, relaxed).verdict === YES) {
        current = relaxed;
        continue;
      }
      // A secret that any guess satisfies protects nothing.
      const guessed = key.control === 'secret' && combine(prepared, current.with([[name, [PROBE]]])).verdict === YES;
      requirements.push({ key: this.displayKey(prepared, name), value: value?.join(', ') ?? null, control: guessed ? 'caller' : key.control });
    }
    return { context: current, requirements, exhausted: true };
  }

  private displayKey(prepared: Prepared, key: string): string {
    for (const list of [prepared.identityAllows, prepared.resourceAllows, prepared.denies, prepared.boundaryAllows ?? []]) {
      for (const { hit } of list) {
        const predicate = hit.statement.conditions.find((p) => p.key === key);
        if (predicate) return predicate.keyName;
      }
    }
    return key;
  }

  // ---------------------------------------------------------------- results

  private allowed(
    query: Query,
    prepared: Prepared,
    context: RequestContext,
    requirements: Requirement[],
    exhaustive: boolean,
  ): Decision {
    const active = (list: Candidate[]): StatementHit[] =>
      list.filter((c) => statementTri(c.hit.statement, prepared, context) !== NO).map((c) => c.hit);
    const viaResource = prepared.resourceAllows.filter((c) => prepared.sameAccount && c.via === 'direct');
    const grants = [...active(prepared.identityAllows), ...active(prepared.resourceAllows)];
    // Within one account a direct grant in the resource policy is sufficient on its own.
    const relevant = viaResource.length && !prepared.identityAllows.length ? active(prepared.resourceAllows) : grants;
    const conditional = !exhaustive || requirements.some((r) => r.control !== 'caller');
    return {
      query,
      verdict: conditional ? 'conditional' : 'allow',
      code: 'ALLOWED',
      action: query.action,
      resource: prepared.resource,
      grants: relevant,
      blockers: [],
      blockedBy: null,
      identityGrants: prepared.subject.type === 'principal' && (prepared.identityOpen || active(prepared.identityAllows).length > 0),
      requirements,
      exhaustive,
    };
  }

  private denied(query: Query, prepared: Prepared, outcome: Outcome, context: RequestContext): Decision {
    const base = {
      query,
      verdict: 'deny' as const,
      action: query.action,
      resource: prepared.resource,
      grants: [],
      requirements: [],
      identityGrants: prepared.subject.type === 'principal' && outcome.identity !== NO,
      exhaustive: true,
    };
    if (outcome.deny === YES) {
      const blockers = prepared.denies.filter((c) => statementTri(c.hit.statement, prepared, context) === YES).map((c) => c.hit);
      return { ...base, code: 'EXPLICIT_DENY', blockers, blockedBy: blockers[0]?.layer ?? null };
    }
    if (outcome.scp === NO) return { ...base, code: 'SCP_NO_ALLOW', blockers: [], blockedBy: 'scp' };
    const resourceNeeded = !prepared.sameAccount || prepared.resourcePolicyMandatory || prepared.subject.type !== 'principal';
    if (resourceNeeded && outcome.resource === NO) {
      return { ...base, code: 'RESOURCE_NO_ALLOW', blockers: [], blockedBy: 'resource' };
    }
    if (outcome.identity === NO) return { ...base, code: 'IDENTITY_NO_ALLOW', blockers: [], blockedBy: 'identity' };
    return { ...base, code: 'BOUNDARY_NO_ALLOW', blockers: [], blockedBy: 'boundary' };
  }

  /** Replays a decision layer by layer, in the order AWS documents. */
  explain(query: Query): { decision: Decision; layers: LayerTrace[] } {
    const decision = this.decide(query);
    const { prepared, context } = this.resolve(query, decision.resource);
    const needed = new Set(decision.requirements.map((r) => r.key.toLowerCase()));
    const outcome = combine(prepared, context);
    const active = (list: Candidate[]): StatementHit[] =>
      list.filter((c) => statementTri(c.hit.statement, prepared, context) === YES).map((c) => c.hit);
    const conditional = (hits: StatementHit[]): boolean =>
      decision.requirements.some((r) => r.control !== 'caller') &&
      hits.length > 0 &&
      hits.every((h) => h.statement.conditions.some((p) => needed.has(p.key)));
    const layers: LayerTrace[] = [];
    const push = (
      layer: LayerTrace['layer'],
      title: string,
      passed: Tri | null,
      statements: StatementHit[],
      detail: string,
    ): void => {
      const outcomeOf = (): LayerTrace['outcome'] => {
        if (passed === null) return 'not-applicable';
        if (passed === NO) return 'fail';
        return conditional(statements) ? 'conditional' : 'pass';
      };
      layers.push({ layer, title, outcome: outcomeOf(), detail, statements });
    };

    const denies = active(prepared.denies);
    push(
      'explicit-deny',
      'Explicit deny',
      not(outcome.deny),
      denies,
      denies.length ? 'A Deny statement matches this request. Nothing can override it.' : 'No Deny statement matches in any policy.',
    );

    if (prepared.subject.type === 'principal') {
      const scpHits = prepared.scpLevels.flatMap((l) => active(l.allows));
      const missing = prepared.scpLevels.filter((l) => active(l.allows).length === 0);
      push(
        'scp',
        'Service control policies',
        prepared.scpLevels.length ? outcome.scp : null,
        scpHits,
        prepared.scpLevels.length === 0
          ? 'No SCP applies to this principal.'
          : missing.length
            ? `No SCP allows the action at ${missing.map((l) => l.target).join(', ')}. Every level must allow it.`
            : `Allowed at every level: ${prepared.scpLevels.map((l) => l.target).join(' → ')}.`,
      );
    }

    const resourceHits = active(prepared.resourceAllows);
    const resourceNeeded = !prepared.sameAccount || prepared.resourcePolicyMandatory || prepared.subject.type !== 'principal';
    push(
      'resource',
      TRUST_ACTIONS.has(query.action.toLowerCase()) ? 'Role trust policy' : 'Resource-based policy',
      resourceNeeded || resourceHits.length ? outcome.resource : null,
      resourceHits,
      prepared.resourceOpen
        ? 'Rewritten by the attacker in an earlier step.'
        : resourceHits.length
          ? prepared.sameAccount
            ? 'Grants access to the caller.'
            : 'Grants access to the caller’s account or principal, as cross-account access requires.'
          : resourceNeeded
            ? prepared.resourceDefaultDelegates
              ? 'Key policy not collected; assuming the default, which delegates to IAM policies.'
              : 'Must allow this caller, and does not.'
            : 'Does not grant anything; identity policies decide within the same account.',
    );

    if (prepared.subject.type === 'principal') {
      const identityHits = active(prepared.identityAllows);
      push(
        'identity',
        'Identity policies',
        outcome.identity === NO && decision.verdict !== 'deny' ? null : outcome.identity,
        identityHits,
        prepared.identityOpen
          ? 'The attacker controls these policies after an earlier step.'
          : identityHits.length
            ? 'At least one statement allows the action.'
            : decision.verdict === 'deny'
              ? 'No statement allows the action on this resource.'
              : 'Not needed: the resource policy names this principal directly.',
      );
      const boundaryHits = prepared.boundaryAllows ? active(prepared.boundaryAllows) : [];
      push(
        'boundary',
        'Permissions boundary',
        prepared.boundaryAllows ? outcome.boundary : null,
        boundaryHits,
        prepared.boundaryAllows
          ? boundaryHits.length
            ? 'The boundary permits the action.'
            : 'The boundary does not permit the action, so identity policies cannot grant it.'
          : 'No boundary is set.',
      );
    }
    return { decision, layers };
  }
}

// -------------------------------------------------------------------- pure evaluation

function statementTri(statement: Statement, prepared: Prepared, context: RequestContext): Tri {
  const resource = resourceMatch(statement, literalPattern(prepared.resource), context);
  return resource === NO ? NO : and(resource, evaluateConditions(statement.conditions, context));
}

/** AWS policy evaluation logic over three truth values. */
function combine(p: Prepared, context: RequestContext): Outcome {
  const any = (list: readonly Candidate[]): Tri => {
    let result: Tri = NO;
    for (const c of list) {
      result = or(result, statementTri(c.hit.statement, p, context));
      if (result === YES) break;
    }
    return result;
  };
  const deny = any(p.denies);
  let scp: Tri = YES;
  for (const level of p.scpLevels) scp = and(scp, any(level.allows));

  const via = (kind: Candidate['via']): Tri => any(p.resourceAllows.filter((c) => c.via === kind));
  const direct = p.resourceOpen ? YES : or(via('direct'), via('session'));
  const role = via('role');
  const account = p.resourceDefaultDelegates ? YES : via('account');
  const resource = or(direct, or(role, account));
  const identity = p.identityOpen ? YES : any(p.identityAllows);
  const boundary = p.boundaryAllows ? any(p.boundaryAllows) : YES;
  const capped = and(identity, boundary);

  let granted: Tri;
  if (p.subject.type !== 'principal') {
    granted = resource;
  } else if (!p.sameAccount) {
    granted = and(capped, resource); // both accounts must agree
  } else {
    // A policy naming the user or session is final. One naming the role is still capped by the boundary.
    const byResource = or(direct, and(role, boundary));
    granted = or(byResource, p.resourcePolicyMandatory ? and(account, capped) : capped);
  }
  return { verdict: and(not(deny), and(scp, granted)), deny, scp, resource, identity, boundary };
}

function resourceMatch(statement: Statement, target: Pattern, context: RequestContext): Tri {
  const list = statement.resources ?? statement.notResources;
  if (!list) return YES; // trust policies have no Resource element
  let result: Tri = NO;
  for (const template of list) {
    const pattern = resolveTemplate(template, context);
    if (pattern === null) {
      // A variable without a value matches nothing. In NotResource that must not turn into "everything":
      // IAM treats the statement as invalid for this request.
      if (statement.notResources) return NO;
      continue;
    }
    if (pattern === 'unknown') result = or(result, MAYBE);
    else if (covers(pattern, target)) {
      result = YES;
      break;
    }
  }
  return statement.resources ? result : not(result);
}

function principalMatch(statement: Statement, subject: Subject): Via | null {
  const deny = statement.effect === 'Deny';
  if (statement.notPrincipals) {
    const listed = matchPrincipals(statement.notPrincipals, subject);
    if (!deny || subject.type !== 'principal') return listed ? null : 'direct';
    // AWS applies Deny with NotPrincipal to everyone who has a boundary, listed or not. Listing the
    // account exempts its root user, not the identities in it.
    return subject.state.boundary !== null || listed === null || listed === 'account' ? 'direct' : null;
  }
  const match = statement.principals ? matchPrincipals(statement.principals, subject) : null;
  // Callers choose their session name, so a Deny on one session is a Deny on none.
  return deny && match === 'session' ? null : match;
}

function matchPrincipals(matcher: NonNullable<Statement['principals']>, subject: Subject): Via | null {
  const account = (id: string): boolean => matcher.aws.some((a) => a === id || a === `arn:aws:iam::${id}:root`);
  switch (subject.type) {
    case 'service':
      return matcher.service.some((s) => regionless(s) === regionless(subject.service)) ? 'direct' : null;
    case 'federated':
      return matcher.any || matcher.federated.includes(subject.provider) ? 'direct' : null;
    case 'anonymous':
      return matcher.any ? 'direct' : null;
    case 'external':
      if (matcher.any || (subject.arn && matcher.aws.includes(subject.arn))) return 'direct';
      return account(subject.accountId) ? 'account' : null;
    case 'principal': {
      const { principal } = subject.state;
      if (matcher.any) return 'direct';
      if (principal.kind === 'user') {
        if (matcher.aws.includes(principal.arn)) return 'direct';
      } else {
        const session = `arn:aws:sts::${principal.accountId}:assumed-role/${principal.name}/`;
        if (matcher.aws.some((a) => a.startsWith(session))) return 'session';
        if (matcher.aws.includes(principal.arn)) return 'role';
      }
      return account(principal.accountId) ? 'account' : null;
    }
  }
}

/** `arn:aws:sts::1:assumed-role/ci/run-7` → `arn:aws:iam::1:role/ci`, the form in which aws:PrincipalArn names a session. */
const sessionRole = (arn: string): string => arn.replace(/^(arn:[^:]+):sts::(\d{12}):assumed-role\/([^/]+)\/.*$/, '$1:iam::$2:role/$3');

/** `states.us-east-1.amazonaws.com` and `states.amazonaws.com` are the same service. */
export const regionless = (service: string): string => service.replace(/\.[a-z]{2}(?:-[a-z]+)+-\d(?=\.amazonaws\.com)/, '');

/** Reads unknown policy variables as an arbitrary value, so that patterns built from them can still be compared. */
const assumeProbe = (context: RequestContext): { lookup: (key: string) => ContextValue } => ({
  lookup: (key) => {
    const value = context.lookup(key);
    return value === undefined ? [PROBE] : value;
  },
});

/** Length of the shortest prefix of `text` that the patterns match, or null. */
function matchLength(patterns: readonly Pattern[], text: string): number | null {
  const pattern = concatPatterns(patterns);
  if (isLiteral(pattern)) return text.startsWith(patternToString(pattern)) ? pattern.length : null;
  for (let end = 0; end <= text.length; end++) if (matches(pattern, text.slice(0, end))) return end;
  return null;
}

function subjectAccount(subject: Subject): string {
  if (subject.type === 'principal') return subject.state.principal.accountId;
  return subject.type === 'external' ? subject.accountId : '';
}

function tagValue(tags: Record<string, string>, key: string): readonly string[] | null {
  for (const [name, value] of Object.entries(tags)) if (name.toLowerCase() === key) return [value];
  return null;
}

/** Orders denials by how far the request got, so that explanations name the most relevant obstacle. */
function rank(d: Decision): number {
  if (d.verdict === 'conditional') return 10;
  if (d.code === 'IDENTITY_NO_ALLOW') return 0;
  if (d.code === 'RESOURCE_NO_ALLOW') return 1;
  return 2;
}

function* combinations<T>(items: readonly T[], size: number, start = 0): Generator<T[]> {
  if (size === 0) {
    yield [];
    return;
  }
  for (let i = start; i <= items.length - size; i++) {
    for (const rest of combinations(items, size - 1, i + 1)) yield [items[i] as T, ...rest];
  }
}

export function subjectKey(subject: Subject): string {
  switch (subject.type) {
    case 'principal':
      return stateKey(subject.state);
    case 'anonymous':
      return 'anonymous';
    case 'external':
      return `external:${subject.accountId}:${subject.arn ?? ''}`;
    case 'service':
      return `service:${subject.service}`;
    case 'federated':
      return `federated:${subject.provider}:${JSON.stringify(subject.claims)}`;
  }
}

function queryKey(q: Query): string {
  const context = q.context ? JSON.stringify(q.context) : '';
  return `${subjectKey(q.subject)} ${q.action} ${q.resource} ${context}${q.resourcePolicyOpen ? ' open' : ''}${q.created ? ' created' : ''}`;
}
