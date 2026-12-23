import { AttackEngine, subjectId, type Exploration, type Path, type Step } from '../attack/engine.ts';
import { DATA_ACCESS, TECHNIQUES, type TechniqueId } from '../attack/techniques.ts';
import { serviceName } from '../catalog/catalog.ts';
import { isUncertain } from '../model/usage.ts';
import type { Environment, Principal, Resource } from '../model/types.ts';
import { shortName } from '../policy/arn.ts';
import { baseState, type Decision, type PrincipalState, type StatementHit, type Subject } from '../policy/authorizer.ts';
import { asArray, statementKey } from '../policy/document.ts';
import { covers, isLiteral, literalPattern } from '../policy/pattern.ts';
import { stableId } from './ids.ts';
import { ANY_ACCOUNT, outsiders, providerHost, PUBLIC_PROVIDERS } from './outsiders.ts';
import { allowStatements, grantedActions, probe } from './privileges.ts';
import { list, nameOf } from './names.ts';
import { refute } from './refute.ts';
import { ADMIN_IMPACT, DATA_IMPACT, exposureOf, principalExposure, scoreRisk, type Exposure, type Risk, type RiskInput } from './risk.ts';
import { COMBINATIONS, RULES, type Category, type RuleId } from './rules.ts';
import type { Analysis, EntryPoint, Finding, FindingGoal, PrincipalSummary, ResourceSummary, UsageSummary } from './types.ts';
import { statementView, stepView, type StatementView, type StepView } from './view.ts';

const DAY = 86_400_000;
const STALE_DAYS = 90;
const PRIVILEGE_ORDER: Record<string, number> = { development: 0, unknown: 1, staging: 1, shared: 2, security: 3, production: 3, management: 4 };

/** Runs every rule over an environment. Deterministic: the same snapshot gives the same result, byte for byte (apart from timing). */
export const analyze = (env: Environment): Analysis => inspect(env).analysis;

/** The unintended part of the path behind a finding, with live engine objects for remediation to work on. */
export interface TracedPath {
  finding: string;
  steps: readonly Step[];
  path: Path;
}

export interface Inspection {
  env: Environment;
  engine: AttackEngine;
  analysis: Analysis;
  traces: TracedPath[];
}

/** Like analyze, and also returns what the result was derived from. */
export function inspect(env: Environment): Inspection {
  const engine = new AttackEngine(env);
  const analyzer = new Analyzer(env, engine);
  return { env, engine, analysis: analyzer.run(), traces: analyzer.traces };
}

interface Anchored {
  root: string;
  lead: readonly Step[];
  core: readonly Step[];
}

interface PathDraft {
  rule: RuleId;
  key: string;
  goal: FindingGoal;
  roots: Set<string>;
  best: { score: number; path: Path; anchored: Anchored; risk: Risk };
  entries: Map<string, EntryPoint>;
  alternatives: Set<TechniqueId>;
}

class Analyzer {
  readonly traces: TracedPath[] = [];
  private readonly env: Environment;
  private readonly engine: AttackEngine;
  private readonly started = Date.now();
  private readonly explorations = new Map<string, Exploration>();
  private readonly outside: { id: string; subject: Subject; exploration: Exploration }[] = [];
  private readonly people: Principal[];
  private readonly authorized: Set<string>;
  private readonly findings: Finding[] = [];
  private readonly usage = new Map<string, UsageSummary>();

  constructor(env: Environment, engine: AttackEngine) {
    this.env = env;
    this.engine = engine;
    this.people = [...env.principals.values()].filter((p) => !p.serviceLinked);
    this.authorized = new Set(env.intent.authorizedAdmins);
  }

  run(): Analysis {
    const { env, engine } = this;
    for (const p of this.people) this.explorations.set(p.arn, engine.explore({ type: 'principal', state: engine.initialState(p) }));
    for (const subject of outsiders(env)) this.outside.push({ id: subjectId(subject), subject, exploration: engine.explore(subject) });

    this.paths();
    this.administrators();
    this.exposedResources();
    this.externalTrust();
    this.excess();
    this.combinations();
    this.guardrails();
    this.hygiene();
    this.cover();

    const refutations = refute(engine, this.explorations, (p) => this.engine.isAdmin(p) !== 'none' || this.reachOf(p.arn).some((x) => x.goal.type === 'admin' && x.goal.account === p.accountId), new Set(this.findings.filter((f) => f.rule === 'EXP-01' || f.rule === 'EXP-04').flatMap((f) => f.subjects)));
    const states = [...this.explorations.values(), ...this.outside.map((o) => o.exploration)].reduce((n, e) => n + e.nodes.size, 0);
    return {
      name: env.name,
      asOf: env.asOf,
      accounts: [...env.accounts.values()].map(({ id, name, environment, isManagement }) => ({ id, name, environment, isManagement })),
      findings: this.findings.sort((a, b) => b.risk.score - a.risk.score || a.rule.localeCompare(b.rule) || a.id.localeCompare(b.id)),
      refutations,
      principals: this.people.map((p) => this.principalSummary(p)),
      resources: this.resourceSummaries(),
      warnings: env.warnings,
      stats: {
        principals: env.principals.size,
        resources: env.resources.size,
        policies: env.managedPolicies.size + [...env.principals.values()].reduce((n, p) => n + p.inline.length + (p.trust ? 1 : 0), 0),
        evaluations: engine.auth.evaluations,
        states,
        milliseconds: Date.now() - this.started,
      },
    };
  }

  // ---------------------------------------------------------------- shared helpers

  private reachOf(arn: string): Path[] {
    return this.explorations.get(arn)?.paths ?? [];
  }

  private accountName(id: string): string {
    return this.env.accounts.get(id)?.name ?? id;
  }

  private adminImpact(account: string): RiskInput['impact'] {
    const a = this.env.accounts.get(account);
    // An administrator reaches all data in the account, so the impact is never lower than that of the data.
    const data = Math.max(0, ...[...this.env.resources.values()].filter((r) => r.accountId === account && DATA_ACCESS[r.type]).map((r) => DATA_IMPACT[r.sensitivity]));
    return { value: Math.max(ADMIN_IMPACT[a?.environment ?? 'unknown'], data), label: `Administrator of ${a?.name ?? account} (${a?.environment ?? 'unknown'})` };
  }

  private dataImpact(resources: readonly string[]): RiskInput['impact'] {
    const found = resources.flatMap((r) => this.env.resources.get(r) ?? []);
    const worst = found.sort((a, b) => DATA_IMPACT[b.sensitivity] - DATA_IMPACT[a.sensitivity])[0] as Resource;
    const more = found.length > 1 ? ` and ${found.length - 1} more` : '';
    return { value: DATA_IMPACT[worst.sensitivity], label: `Reads ${worst.sensitivity} data in ${worst.name}${more}` };
  }

  /** The worst thing that can follow from controlling an identity. */
  private consequence(arn: string, fallback: RiskInput['impact']): Pick<RiskInput, 'impact' | 'steps' | 'requirements'> {
    let best: Pick<RiskInput, 'impact' | 'steps' | 'requirements'> = { impact: fallback };
    let value = fallback.value;
    for (const path of this.reachOf(arn)) {
      const impact = path.goal.type === 'admin' ? this.adminImpact(path.goal.account) : this.dataImpact([path.goal.resource]);
      const score = impact.value * path.likelihood;
      if (score <= value) continue;
      value = score;
      best = { impact: { ...impact, label: `${this.name(arn)} could reach: ${impact.label.toLowerCase()}` }, steps: path.steps, requirements: path.goal.type === 'admin' ? path.goal.requirements : [] };
    }
    return best;
  }

  private scale(account: string, impact: number): number {
    return Math.round((impact * ADMIN_IMPACT[this.env.accounts.get(account)?.environment ?? 'unknown']) / 100);
  }

  private add(rule: RuleId, input: Omit<Finding, 'id' | 'rule' | 'category' | 'goal' | 'steps' | 'alternatives' | 'entryPoints' | 'outsiders' | 'facts' | 'coveredBy'> & Partial<Finding> & { key: string }): string {
    const { key, ...rest } = input;
    const id = stableId(rule, key);
    this.findings.push({
      id, rule, category: RULES[rule].category, goal: null, steps: [], alternatives: [], entryPoints: [], outsiders: [], facts: [], coveredBy: null, ...rest,
    });
    return id;
  }

  private readonly name = (id: string): string => nameOf(this.env, id);
  private readonly view = (step: Step): StepView => stepView(this.env, step);

  // ---------------------------------------------------------------- attack paths

  /**
   * Drops leading steps that are plainly intended (a person assuming the role made for them), so that the
   * finding starts where the unintended part begins. The dropped steps are kept as the entry point.
   */
  private anchor(start: Subject, steps: readonly Step[]): Anchored {
    let root = subjectId(start);
    let i = 0;
    for (; i < steps.length; i++) {
      const step = steps[i] as Step;
      const intended = step.sanctioned || (i === 0 && start.type !== 'principal');
      const isAssume = step.technique === 'assume-role' || step.technique === 'assume-role-web-identity';
      if (!intended || !isAssume || step.actor !== root || steps.slice(i + 1).some((s) => s.actor === root)) break;
      root = step.target;
    }
    return { root, lead: steps.slice(0, i), core: steps.slice(i) };
  }

  private paths(): void {
    const drafts = new Map<string, PathDraft>();
    const starts = [
      ...this.people.filter((p) => !this.authorized.has(p.arn)).map((p) => ({ subject: { type: 'principal', state: this.engine.initialState(p) } as Subject, exploration: this.explorations.get(p.arn) as Exploration })),
      ...this.outside,
    ];
    for (const { subject, exploration } of starts) {
      const adminOf = new Set(exploration.paths.flatMap((p) => (p.goal.type === 'admin' ? [p.goal.account] : [])));
      const home = subject.type === 'principal' ? subject.state.principal.accountId : '';
      for (const path of exploration.paths) {
        const anchored = this.anchor(subject, path.steps);
        const { core } = anchored;
        // Whoever administers an account owns its data; reporting that separately would only repeat the finding.
        if (path.goal.type === 'data' && adminOf.has(this.env.resources.get(path.goal.resource)?.accountId ?? '')) continue;
        const direct = core.length === 0 || (core.length === 1 && (core[0] as Step).technique === 'read-data');
        if (direct) {
          this.trustChain(drafts, subject, path, anchored, home);
          continue;
        }
        this.draft(drafts, path.goal.type === 'admin' ? 'ESC-01' : 'ESC-02', subject, path, anchored);
      }
    }
    for (const d of drafts.values()) this.pathFinding(d);
  }

  /** ESC-03: deliberate hops that together cross into a more protected environment. */
  private trustChain(drafts: Map<string, PathDraft>, start: Subject, path: Path, anchored: Anchored, home: string): void {
    const { lead } = anchored;
    const target = path.goal.type === 'admin' ? path.goal.account : (this.env.resources.get(path.goal.resource)?.accountId ?? '');
    const rank = (id: string): number => PRIVILEGE_ORDER[this.env.accounts.get(id)?.environment ?? 'unknown'] ?? 1;
    if (start.type !== 'principal' || lead.length < 2 || rank(target) <= rank(home) || rank(target) < 3) return;
    const first = lead[0] as Step;
    const last = lead.at(-1) as Step;
    const principal = this.env.principals.get(first.actor) as Principal;
    const role = this.env.principals.get(last.target);
    // A direct grant to the same role means the chain adds nothing.
    if (!role || this.engine.moves(this.engine.initialState(principal)).some((s) => s.technique === 'assume-role' && s.target === role.arn)) return;
    const steps = [...lead, ...anchored.core];
    this.draft(drafts, 'ESC-03', start, path, { root: first.actor, lead: [], core: steps });
  }

  private draft(drafts: Map<string, PathDraft>, rule: RuleId, start: Subject, path: Path, anchored: Anchored): void {
    const { root, lead, core } = anchored;
    const isData = path.goal.type === 'data';
    const relevant = isData && core.at(-1)?.technique === 'read-data' ? core.slice(0, -1) : core;
    const signature = relevant.map((s) => {
      const grants = [...new Set(s.checks.flatMap((c) => c.grants.map((g) => statementKey(g.statement))))].sort().join(',');
      return `${s.technique}>${s.target === root ? 'self' : s.target}[${grants}]`;
    });
    const key = [rule, path.goal.type === 'admin' ? path.goal.account : 'data', ...signature].join(' ');

    const exposure = exposureOf(this.env, start);
    const impact = path.goal.type === 'admin' ? this.adminImpact(path.goal.account) : this.dataImpact([path.goal.resource]);
    const requirements = path.goal.type === 'admin' ? path.goal.requirements : [];
    const risk = scoreRisk({ impact, steps: path.steps, requirements, exposure });
    const id = subjectId(start);
    const entry: EntryPoint = { id, name: this.name(id), exposure, lead: lead.map(this.view), score: risk.score };

    const existing = drafts.get(key);
    if (!existing) {
      const goal: FindingGoal = path.goal.type === 'admin' ? { type: 'admin', account: path.goal.account, via: path.goal.via, requirements } : { type: 'data', resources: [path.goal.resource] };
      drafts.set(key, {
        rule, key, goal, roots: new Set([root]), entries: new Map([[id, entry]]), alternatives: new Set(path.alternatives),
        best: { score: impact.value * path.likelihood * exposure.value, path, anchored, risk },
      });
      return;
    }
    existing.roots.add(root);
    if ((existing.entries.get(id)?.score ?? -1) < entry.score) existing.entries.set(id, entry);
    for (const a of path.alternatives) existing.alternatives.add(a);
    if (existing.goal.type === 'data' && path.goal.type === 'data' && !existing.goal.resources.includes(path.goal.resource)) existing.goal.resources.push(path.goal.resource);
    const score = impact.value * path.likelihood * exposure.value;
    if (score > existing.best.score) existing.best = { score, path, anchored, risk };
  }

  private pathFinding(d: PathDraft): void {
    const { path, anchored } = d.best;
    const entryPoints = [...d.entries.values()].sort((a, b) => b.score - a.score || a.id.localeCompare(b.id));
    const place = new Map(entryPoints.map((e, i) => [e.id, i]));
    const roots = [...d.roots].sort((a, b) => (place.get(a) ?? 999) - (place.get(b) ?? 999) || a.localeCompare(b));
    const start = entryPoints[0] as EntryPoint;
    const { goal } = d;
    if (goal.type === 'data') goal.resources.sort();
    const requirements = path.goal.type === 'admin' ? path.goal.requirements : [];
    const impact = goal.type === 'admin' ? this.adminImpact(goal.account) : this.dataImpact(goal.resources);
    const risk = scoreRisk({ impact, steps: path.steps, requirements, exposure: exposureOf(this.env, path.start), breadth: entryPoints.filter((e) => !e.id.startsWith('external:')).length });
    const first = anchored.core[0] as Step;
    const who = list(roots.map((r) => this.name(r)), 2);
    const what = goal.type === 'admin' ? `become administrator of ${this.accountName(goal.account)}` : `read ${list(goal.resources.map((r) => this.env.resources.get(r)?.name ?? r), 2)}`;
    const steps = anchored.core.map(this.view);
    const anchorPolicies = [...new Set(first.checks.flatMap((c) => c.grants.map((g) => g.statement.policy.id)))].sort();
    const chain = d.rule === 'ESC-03';
    const id = this.add(d.rule, {
      key: [goal.type === 'admin' ? goal.account : 'data', first.technique, ...anchorPolicies, anchored.core.map((s) => s.target === anchored.root ? 'self' : s.target).join('>')].join('|'),
      title: chain ? `${who} can ${goal.type === 'admin' ? 'reach administrator access in' : 'reach sensitive data in'} ${this.accountName(goal.type === 'admin' ? goal.account : (this.env.resources.get(goal.resources[0] as string)?.accountId ?? ''))} through ${anchored.core.length - (goal.type === 'data' ? 1 : 0)} roles` : `${who} can ${what}`,
      summary: narrate(anchored.core, (id) => this.name(id)) + (start.id !== roots[0] && anchored.lead.length ? ` ${start.name} can start this by assuming ${this.name(anchored.root)}.` : ''),
      account: this.env.principals.get(anchored.root)?.accountId ?? (goal.type === 'admin' ? goal.account : ''),
      subjects: roots,
      goal,
      steps,
      alternatives: [...d.alternatives].filter((t) => t !== steps.at(-1)?.technique).sort().map((technique) => ({ technique, name: TECHNIQUES[technique].name })),
      entryPoints,
      evidence: uniqueStatements(anchored.core.flatMap((s) => s.checks.flatMap((c) => c.grants))),
      facts: path.state ? this.limits(path.state) : [],
      recommendation: chain ? 'Break the chain at the hop that crosses environments: let that role trust only identities from its own environment.' : TECHNIQUES[first.technique].advice,
      risk,
    });
    this.traces.push({ finding: id, steps: anchored.core, path });
  }

  // ---------------------------------------------------------------- administrators

  private administrators(): void {
    for (const p of this.people) {
      if (this.engine.isAdmin(p) === 'none' || this.authorized.has(p.arn)) continue;
      const { requirements, checks } = this.engine.admin(baseState(p));
      const usage = this.usageOf(p);
      const evidence = uniqueStatements(checks[0]?.grants ?? []);
      this.add('ADM-01', {
        key: p.arn,
        title: `${this.name(p.arn)} is an administrator of ${this.accountName(p.accountId)}`,
        summary: usage
          ? `It is not an approved administrator, and it used ${usage.used} of the ${usage.granted.toLocaleString('en-US')} actions it is granted.`
          : 'It is not on the list of approved administrators.',
        account: p.accountId,
        subjects: [p.arn],
        entryPoints: this.selfEntry(p),
        evidence,
        facts: [...(usage ? [{ label: 'Actions granted', value: usage.granted.toLocaleString('en-US') }, { label: 'Actions used', value: String(usage.used) }] : []), ...this.limits(baseState(p))],
        recommendation: 'Replace administrator access with a policy that covers what the identity does, or add it to the approved administrators if this is intended.',
        risk: scoreRisk({ impact: this.adminImpact(p.accountId), requirements: requirements.filter((r) => r.control !== 'caller'), exposure: principalExposure(this.env, p) }),
      });
    }
  }

  /** Services that an SCP or RCP keeps from everybody in the account, administrators included. */
  private limits(state: PrincipalState): Finding['facts'] {
    const services = this.engine.admin(state).withheld.map((d) => serviceName(d.action.split(':')[0] as string));
    return services.length ? [{ label: 'Out of reach because of an organization policy', value: list(services) }] : [];
  }

  private selfEntry(p: Principal): EntryPoint[] {
    const exposure = this.bestExposure(p);
    return [{ id: p.arn, name: this.name(p.arn), exposure, lead: [], score: 0 }];
  }

  /** How exposed an identity is, taking into account outsiders that can assume it. */
  private bestExposure(p: Principal): Exposure {
    let best = principalExposure(this.env, p);
    for (const { subject, exploration } of this.outside) {
      const node = exploration.nodes.get(p.arn) ?? exploration.nodes.get(`${p.arn}|nomfa`);
      if (node?.derivation?.type !== 'move' || node.derivation.from.derivation) continue; // directly, not after another attack
      const e = exposureOf(this.env, subject);
      const value = e.value * Math.exp(-node.cost);
      if (value > best.value) best = { value, label: e.label };
    }
    return best;
  }

  // ---------------------------------------------------------------- exposure

  private exposedResources(): void {
    const strangers = this.outside.flatMap(({ subject: s }) => (s.type === 'external' && s.accountId !== ANY_ACCOUNT && !this.env.intent.trustedAccounts.includes(s.accountId) ? [s] : []));
    for (const r of this.env.resources.values()) {
      if (!r.policy) continue;
      const anyone: Subject[] = [{ type: 'anonymous' }, { type: 'external', accountId: ANY_ACCOUNT }];
      const from = anyone.find((s) => this.outsideAccess(s, r));
      const isPublic = from && this.outsideAccess(from, r);
      if (isPublic) {
        if (!this.env.intent.publicResources.includes(r.arn)) this.reportShared('EXP-01', r, isPublic, from, { value: 1, label: 'Open to the internet' }, 'Anyone on the internet');
        continue;
      }
      const reported = new Set<string>();
      for (const subject of strangers) {
        const { accountId } = subject;
        const access = reported.has(accountId) ? null : this.outsideAccess(subject, r);
        if (!access) continue;
        reported.add(accountId);
        this.reportShared('EXP-04', r, access, subject, { value: 0.85, label: `Open to unknown account ${accountId}` }, `Account ${accountId}`, accountId);
      }
    }
  }

  private outsideAccess(subject: Subject, r: Resource): { can: string[]; grants: StatementHit[] } | null {
    if (this.engine.closedToOutsiders(subject, r)) return null;
    const data = DATA_ACCESS[r.type];
    const other: Record<string, [string, string]> = { 'kms:key': ['use the key to decrypt', 'kms:Decrypt'], 'lambda:function': ['invoke it', 'lambda:InvokeFunction'], 'sns:topic': ['subscribe to it', 'sns:Subscribe'] };
    const can: string[] = [];
    const grants: StatementHit[] = [];
    if (data) {
      const read = this.engine.readChecks(subject, r);
      if (read && this.usable(read)) {
        can.push('read it');
        grants.push(...read.flatMap((d) => d.grants));
      }
      const write = this.engine.auth.decide({ subject, action: data.write, resource: data.resource.replace('@', r.arn) });
      if (this.usable([write])) {
        can.push('write to it');
        grants.push(...write.grants);
      }
    } else if (other[r.type]) {
      const [label, action] = other[r.type] as [string, string];
      const d = this.engine.auth.decide({ subject, action, resource: r.arn });
      if (this.usable([d])) {
        can.push(label);
        grants.push(...d.grants);
      }
    }
    return can.length ? { can, grants } : null;
  }

  /** Access that depends on something an outsider cannot provide is not public. */
  private readonly usable = (checks: readonly Decision[]): boolean => checks.every((d) => d.verdict !== 'deny' && d.requirements.every((r) => r.control === 'caller'));

  private reportShared(rule: RuleId, r: Resource, access: { can: string[]; grants: StatementHit[] }, from: Subject, exposure: Exposure, who: string, discriminator = ''): void {
    const writes = access.can.includes('write to it');
    const value = Math.max(DATA_IMPACT[r.sensitivity], writes ? 60 : 0, DATA_ACCESS[r.type] ? 0 : 35);
    this.add(rule, {
      key: `${r.arn}|${discriminator}`,
      title: `${who} can ${list(access.can)}: ${r.name}`,
      summary: `The policy of ${r.name} (${r.sensitivity} data) grants this${rule === 'EXP-01' ? ' to every caller, with or without an AWS account' : ` to account ${discriminator}, which is not in the organization or on the list of known third parties`}.`,
      account: r.accountId,
      subjects: [r.arn],
      outsiders: [subjectId(from)],
      evidence: uniqueStatements(access.grants),
      facts: [{ label: 'Sensitivity', value: r.sensitivity }],
      recommendation: rule === 'EXP-01' ? 'Remove the public statement and turn on Block Public Access. If publishing is intended, use a separate bucket and mark it as public.' : 'Remove the account from the policy, or record it as a known third party if the sharing is agreed.',
      risk: scoreRisk({ impact: { value, label: writes && value === 60 ? 'Outsiders can change its contents' : `Holds ${r.sensitivity} data` }, exposure }),
    });
  }

  private externalTrust(): void {
    const federated = new Map<string, { role: Principal; decision: Decision; from: string; provider: string; claims: string }>();
    const unknown = new Map<string, { role: Principal; decision: Decision; accounts: string[]; known: boolean }>();
    for (const { subject } of this.outside) {
      if (subject.type !== 'external' && subject.type !== 'federated') continue;
      for (const role of this.people) {
        if (role.kind !== 'role' || !role.trust) continue;
        const action = subject.type === 'external' ? 'sts:AssumeRole' : 'sts:AssumeRoleWithWebIdentity';
        const decision = this.engine.auth.decide({ subject, action, resource: role.arn });
        if (decision.verdict === 'deny') continue;
        if (subject.type === 'federated') {
          if (!federated.has(role.arn)) federated.set(role.arn, { role, decision, from: subjectId(subject), provider: subject.provider, claims: String(Object.values(subject.claims)[0]) });
          continue;
        }
        const known = this.env.intent.trustedAccounts.includes(subject.accountId);
        const protectedBySecret = decision.requirements.some((r) => r.control === 'secret');
        if (known && protectedBySecret) continue;
        const key = `${role.arn}|${known}`;
        const entry = unknown.get(key);
        if (entry?.accounts.includes(subject.accountId)) continue;
        if (entry) entry.accounts.push(subject.accountId);
        else unknown.set(key, { role, decision, accounts: [subject.accountId], known });
      }
    }
    for (const { role, decision, accounts, known } of unknown.values()) {
      const anyone = accounts.includes(ANY_ACCOUNT);
      const who = anyone ? 'any AWS account' : `account ${list(accounts)}`;
      const consequence = this.consequence(role.arn, { value: this.scale(role.accountId, 45), label: `Control of ${this.name(role.arn)}` });
      this.add('EXP-02', {
        key: `${role.arn}|${known}`,
        title: anyone ? `Any AWS account can assume ${this.name(role.arn)}` : known ? `${this.name(role.arn)} trusts a vendor without an external ID` : `${this.name(role.arn)} trusts an unknown account`,
        summary: known
          ? `Another customer of ${who} could ask it to use this role on their behalf. Without an external ID, the vendor cannot tell the requests apart.`
          : `The trust policy lets ${who} assume the role${anyone ? '' : ', and that account is not on the list of known third parties'}.`,
        account: role.accountId, subjects: [role.arn],
        outsiders: accounts.map((accountId) => subjectId({ type: 'external', accountId })),
        evidence: uniqueStatements(decision.grants),
        recommendation: known ? 'Require sts:ExternalId in the trust policy, with a value that is unique to your organization.' : 'Remove the account from the trust policy, or record it as a known third party and require an external ID.',
        risk: scoreRisk({ ...consequence, exposure: known ? { value: 0.6, label: 'Needs a mistake at the vendor' } : anyone ? { value: 1, label: 'Open to every AWS customer' } : { value: 0.85, label: 'Open to an unknown account' } }),
      });
    }
    for (const { role, decision, from, provider, claims } of federated.values()) {
      const name = PUBLIC_PROVIDERS[providerHost(provider)]?.name ?? provider;
      this.add('EXP-03', {
        key: role.arn,
        title: `Anyone with a ${name} account can assume ${this.name(role.arn)}`,
        summary: `The trust policy accepts a token with the subject “${claims}”, which an attacker can obtain by creating a repository with a matching name.`,
        account: role.accountId, subjects: [role.arn], outsiders: [from],
        evidence: uniqueStatements(decision.grants),
        facts: [{ label: 'Token subject that is accepted', value: claims }],
        recommendation: 'End the organization name with a slash and pin the repository and branch, for example repo:your-org/your-repo:ref:refs/heads/main.',
        risk: scoreRisk({ ...this.consequence(role.arn, { value: this.scale(role.accountId, 50), label: `Control of ${this.name(role.arn)}` }), exposure: { value: 0.95, label: 'Needs a free account at the identity provider' } }),
      });
    }
  }

  // ---------------------------------------------------------------- excess

  private usageOf(p: Principal): UsageSummary | null {
    const recorded = this.env.usage.get(p.arn);
    if (!recorded) return null;
    let summary = this.usage.get(p.arn);
    if (!summary) {
      const granted = grantedActions(this.engine, p);
      const used = new Set(Object.keys(recorded.actions).map((a) => a.toLowerCase()));
      const uncertain = new Set([...granted].filter((a) => !used.has(a.lower) && isUncertain(recorded, a.lower)));
      const unused = [...granted].filter((a) => !used.has(a.lower) && !uncertain.has(a));
      summary = {
        granted: granted.size,
        used: [...granted].filter((a) => used.has(a.lower)).length,
        uncertain: uncertain.size,
        unusedPrivileged: unused.filter((a) => a.level === 'Permissions management').map((a) => a.id).sort(),
        unusedWrite: unused.filter((a) => a.level === 'Write').length,
      };
      this.usage.set(p.arn, summary);
    }
    return summary;
  }

  /** Reports the same cause once, for everyone it applies to. */
  private grouped(rule: RuleId, hits: { principal: Principal; key: string; grants: StatementHit[]; input: (who: string, count: number) => Pick<Finding, 'title' | 'summary' | 'recommendation'> & { impact: RiskInput['impact']; facts?: Finding['facts'] } }[]): void {
    const groups = new Map<string, typeof hits>();
    for (const h of hits) {
      const group = groups.get(h.key);
      if (group) group.push(h);
      else groups.set(h.key, [h]);
    }
    for (const [key, group] of groups) {
      const members = group.map((h) => h.principal).sort((a, b) => this.bestExposure(b).value - this.bestExposure(a).value || a.arn.localeCompare(b.arn));
      const first = group[0] as (typeof hits)[number];
      const { impact, facts, ...text } = first.input(list(members.map((m) => this.name(m.arn)), 2), members.length);
      this.add(rule, {
        key, ...text, facts: facts ?? [],
        account: (members[0] as Principal).accountId,
        subjects: members.map((m) => m.arn),
        evidence: uniqueStatements(first.grants),
        risk: scoreRisk({ impact, exposure: this.bestExposure(members[0] as Principal), breadth: members.length }),
      });
    }
  }

  private excess(): void {
    const ordinary = this.people.filter((p) => this.engine.isAdmin(p) === 'none');
    const pass: Parameters<Analyzer['grouped']>[1] = [];
    const unused: typeof pass = [];
    const notAction: typeof pass = [];
    const wildcard: typeof pass = [];
    const secrets: typeof pass = [];
    for (const p of ordinary) {
      const env = this.env.accounts.get(p.accountId)?.environment ?? 'unknown';
      const usage = this.usageOf(p);
      if (usage && (usage.unusedPrivileged.length >= 3 || (usage.granted >= 25 && (usage.unusedPrivileged.length > 0 || usage.unusedWrite >= 25)))) {
        const services = [...new Set(usage.unusedPrivileged.map((a) => a.split(':')[0] as string))];
        const relevant = usage.unusedPrivileged.map((a) => literalPattern(a.toLowerCase()));
        const evidence = allowStatements(this.engine, p, (s) => !s.actions || (relevant.length ? relevant.some((a) => s.actions?.some((x) => covers(x, a))) : s.actions.some((x) => !isLiteral(x))));
        unused.push({
          principal: p, key: keysOf(evidence), grants: evidence,
          input: (who, n) => ({
            title: `${who} ${n > 1 ? 'do' : 'does'} not use ${percent(usage.granted - usage.used - usage.uncertain, usage.granted)} of ${n > 1 ? 'their' : 'its'} permissions`,
            summary: usage.unusedPrivileged.length
              ? `Unused actions include ${usage.unusedPrivileged.length} that change permissions (${list(services.map(serviceName))}).`
              : `Unused actions include ${usage.unusedWrite} that change resources.`,
            facts: [
              { label: 'Actions granted', value: usage.granted.toLocaleString('en-US') },
              { label: 'Actions used', value: String(usage.used) },
              ...(usage.uncertain ? [{ label: 'Actions that may have been used', value: String(usage.uncertain) }] : []),
              { label: 'Unused permissions-management actions', value: String(usage.unusedPrivileged.length) },
              { label: 'Unused write actions', value: String(usage.unusedWrite) },
            ],
            recommendation: 'Replace the policy with one generated from the actions that were used.',
            impact: { value: this.scale(p.accountId, usage.unusedPrivileged.length ? 50 : 30), label: usage.unusedPrivileged.length ? 'Unused permissions that change permissions' : 'Unused write access' },
          }),
        });
      }

      const passes = probe(this.engine, p, 'iam:PassRole');
      if (passes.verdict === 'allow' && passes.requirements.length === 0) {
        pass.push({
          principal: p, key: keysOf(passes.grants), grants: passes.grants,
          input: (who) => ({
            title: `${who} can pass any role to any service`,
            summary: 'iam:PassRole is allowed on every role and is not tied to a service. Any new permission to create compute turns this into a path to every role in the account.',
            recommendation: 'List the roles that are passed, and add a condition on iam:PassedToService.',
            impact: { value: this.scale(p.accountId, 50), label: `Any role in a ${env} account can be handed to a service` },
          }),
        });
      }
      const secret = probe(this.engine, p, 'secretsmanager:GetSecretValue');
      if (secret.verdict !== 'deny') {
        const count = [...this.env.resources.values()].filter((r) => r.type === 'secretsmanager:secret' && r.accountId === p.accountId).length;
        secrets.push({
          principal: p, key: keysOf(secret.grants), grants: secret.grants,
          input: (who) => ({
            title: `${who} can read every secret in ${this.accountName(p.accountId)}`,
            summary: `The permission is not limited to specific secrets${count ? `. It covers the ${count} that exist now and all future ones` : ''}.`,
            recommendation: 'List the secrets that are needed by ARN, or select them by tag.',
            impact: { value: this.scale(p.accountId, 65), label: `Every secret in a ${env} account` },
          }),
        });
      }
      const custom = allowStatements(this.engine, p, (s) => !s.policy.id.startsWith('arn:aws:iam::aws:'));
      for (const hit of custom) {
        const { raw, policy, conditions } = hit.statement;
        if (raw.NotAction !== undefined) {
          notAction.push({
            principal: p, key: statementKey(hit.statement), grants: [hit],
            input: (who, n) => ({
              title: `${policy.name} allows everything except ${list(asArray(raw.NotAction))}`,
              summary: `Allow with NotAction grants ${n > 1 ? `${n} identities` : who} every other action, including those of services that do not exist yet.`,
              recommendation: 'List the allowed actions instead. To forbid something everywhere, use Deny with Action.',
              impact: { value: this.scale(p.accountId, 45), label: 'Open-ended permissions' },
            }),
          });
        }
        const broad = asArray(raw.Action).filter((a) => /^[a-z0-9-]+:\*$/i.test(a));
        if (broad.length && conditions.length === 0 && asArray(raw.Resource).includes('*') && !usage) {
          wildcard.push({
            principal: p, key: policy.id, grants: [hit],
            input: (who, n) => ({
              title: `${policy.name} grants full control of ${list(broad.map((b) => serviceName(b.slice(0, -2).toLowerCase())), 2)}`,
              summary: `${n > 1 ? `${n} identities have` : `${who} has`} every action on every resource, including deleting them and changing who has access.`,
              recommendation: 'List the actions that are needed, and limit them to the resources this identity works with.',
              impact: { value: this.scale(p.accountId, 35), label: 'Full control of a service' },
            }),
          });
        }
      }
    }
    this.grouped('EXC-01', unused);
    this.grouped('EXC-02', pass);
    this.grouped('EXC-05', secrets);
    this.grouped('EXC-03', notAction);
    this.grouped('EXC-04', wildcard);
  }

  private combinations(): void {
    const hits: Parameters<Analyzer['grouped']>[1][] = COMBINATIONS.map(() => []);
    for (const p of this.people) {
      if (this.engine.isAdmin(p) !== 'none') continue;
      COMBINATIONS.forEach((combination, i) => {
        const met: { name: string; decision: Decision }[] = [];
        for (const ability of combination.abilities) {
          const decision = ability.anyOf.filter((a) => this.engine.mayAllow(baseState(p), a)).map((a) => probe(this.engine, p, a)).find((d) => d.verdict !== 'deny');
          if (!decision) return;
          met.push({ name: ability.name, decision });
        }
        const grants = met.flatMap((m) => m.decision.grants);
        hits[i]?.push({
          principal: p, key: `${i}|${keysOf(grants)}`, grants,
          input: (who) => ({
            title: `${who} can ${list(met.map((m) => m.name))}`,
            summary: `${RULES[combination.rule].description} The combination here is ${list(met.map((m) => m.decision.action))}.`,
            recommendation: 'Give the two abilities to different identities, and add a service control policy that reserves the more dangerous one.',
            impact: { value: this.scale(p.accountId, combination.impact), label: `${RULES[combination.rule].title} in ${this.accountName(p.accountId)}` },
          }),
        });
      });
    }
    COMBINATIONS.forEach((c, i) => this.grouped(c.rule, hits[i] ?? []));
  }

  private guardrails(): void {
    for (const p of this.people) {
      if (!p.boundary || this.engine.isAdmin(p) !== 'none') continue;
      if (this.reachOf(p.arn).some((x) => x.goal.type === 'admin' && x.goal.account === p.accountId)) continue; // part of that path already
      const step = this.engine.moves(this.engine.initialState(p)).find((s) => s.technique === 'remove-boundary' && s.target === p.arn);
      if (!step) continue;
      this.add('GRD-01', {
        key: p.arn,
        title: `${this.name(p.arn)} can remove its own permissions boundary`,
        summary: `${shortName(p.boundary)} is meant to cap what ${this.name(p.arn)} can do, and ${step.checks[0]?.action} is allowed on itself.`,
        account: p.accountId, subjects: [p.arn], steps: [this.view(step)], entryPoints: this.selfEntry(p),
        evidence: uniqueStatements(step.checks.flatMap((c) => c.grants)),
        recommendation: TECHNIQUES['remove-boundary'].advice,
        risk: scoreRisk({ impact: { value: this.scale(p.accountId, 55), label: 'The guardrail is optional' }, exposure: this.bestExposure(p) }),
      });
    }
  }

  // ---------------------------------------------------------------- hygiene

  private hygiene(): void {
    const now = Date.parse(this.env.asOf);
    const age = (iso: string | undefined | null): number | null => (iso ? Math.floor((now - Date.parse(iso)) / DAY) : null);
    for (const p of this.people) {
      const c = p.credentials;
      if (c?.console && !c.mfa) {
        this.add('HYG-01', {
          key: p.arn, title: `${this.name(p.arn)} signs in without MFA`,
          summary: 'A stolen or guessed password is enough to use this identity.',
          account: p.accountId, subjects: [p.arn], evidence: [],
          recommendation: 'Enroll an MFA device, and deny everything except MFA enrollment while aws:MultiFactorAuthPresent is false.',
          risk: scoreRisk({ ...this.consequence(p.arn, { value: this.scale(p.accountId, 40), label: `Control of ${this.name(p.arn)}` }), exposure: principalExposure(this.env, p) }),
        });
      }
      const old = (c?.accessKeys ?? []).map((k) => ({ days: age(k.createdAt), used: age(k.lastUsedAt) })).filter((k) => (k.days ?? 0) > STALE_DAYS).sort((a, b) => (b.days ?? 0) - (a.days ?? 0))[0];
      if (old) {
        this.add('HYG-02', {
          key: p.arn, title: `${this.name(p.arn)} has an access key that is ${old.days} days old`,
          summary: old.used === null || old.used > STALE_DAYS ? 'The key has not been used recently, so it can probably be deleted.' : `The key was last used ${old.used === 0 ? 'today' : `${old.used} days ago`}.`,
          account: p.accountId, subjects: [p.arn], evidence: [],
          facts: [{ label: 'Key age', value: `${old.days} days` }, { label: 'Last used', value: old.used === null ? 'never' : `${old.used} days ago` }],
          recommendation: 'Replace the key with a role where possible. Otherwise rotate it, and delete keys that are not in use.',
          risk: scoreRisk({ impact: { value: this.scale(p.accountId, 35), label: 'Long-lived credential' }, exposure: { value: 0.8, label: 'Keys leak through code, laptops and logs' } }),
        });
      }
      const idle = age(p.lastUsedAt);
      if (p.kind === 'role' && idle !== null && idle > STALE_DAYS && !this.authorized.has(p.arn)) {
        const privileged = this.reachOf(p.arn).find((x) => x.goal.type === 'admin') ?? this.reachOf(p.arn)[0];
        if (!privileged) continue;
        const { impact } = this.consequence(p.arn, { value: 40, label: `Control of ${this.name(p.arn)}` });
        this.add('HYG-03', {
          key: p.arn, title: `${this.name(p.arn)} is privileged and has not been used for ${idle} days`,
          summary: `It can reach ${privileged.goal.type === 'admin' ? `administrator access in ${this.accountName(privileged.goal.account)}` : 'sensitive data'}, and nobody would notice it being used.`,
          account: p.accountId, subjects: [p.arn], evidence: [],
          facts: [{ label: 'Last used', value: `${idle} days ago` }],
          recommendation: 'Delete the role. If it is kept for emergencies, record it as an approved administrator and alert on its use.',
          risk: scoreRisk({ impact: { value: Math.round(impact.value * 0.6), label: `${impact.label}, weighed at 60% because the role is idle` }, exposure: this.bestExposure(p) }),
        });
      }
    }
  }

  /**
   * An identity on a path to administrator usually trips several smaller rules as well. Those stay in the
   * result, marked as covered, so that reports can lead with the cause.
   */
  private cover(): void {
    const parents = this.findings.filter((f) => (f.rule === 'ESC-01' && f.goal?.type === 'admin') || f.rule === 'ADM-01');
    const minor: Category[] = ['privilege', 'combination', 'guardrail'];
    for (const f of this.findings) {
      if (f.rule === 'ADM-01' || (!minor.includes(f.category) && f.rule !== 'HYG-03')) continue;
      const parent = parents
        .filter((p) => f.subjects.some((s) => p.subjects.includes(s)) && (p.goal?.type !== 'admin' || p.goal.account === f.account))
        .sort((a, b) => b.risk.score - a.risk.score)[0];
      const covered = parent && f.subjects.every((s) => this.authorized.has(s) || parents.some((p) => p.subjects.includes(s)));
      if (covered) f.coveredBy = parent.id;
    }
  }

  // ---------------------------------------------------------------- summaries

  private principalSummary(p: Principal): PrincipalSummary {
    const goals = this.reachOf(p.arn).map((x) => x.goal);
    return {
      arn: p.arn, name: this.name(p.arn), kind: p.kind, account: p.accountId,
      admin: this.engine.isAdmin(p),
      authorizedAdmin: this.authorized.has(p.arn),
      serviceLinked: p.serviceLinked,
      exposure: principalExposure(this.env, p),
      boundary: p.boundary,
      reachesAdmin: goals.flatMap((g) => (g.type === 'admin' ? [g.account] : [])).sort(),
      reachesData: goals.flatMap((g) => (g.type === 'data' ? [g.resource] : [])).sort(),
      usage: this.usageOf(p),
      lastUsedAt: p.lastUsedAt,
    };
  }

  private resourceSummaries(): ResourceSummary[] {
    const direct = new Map<string, Set<string>>();
    const indirect = new Map<string, Set<string>>();
    const put = (map: Map<string, Set<string>>, key: string, value: string): void => {
      const set = map.get(key);
      if (set) set.add(value);
      else map.set(key, new Set([value]));
    };
    const all = [...this.explorations].map(([id, exploration]) => ({ id, exploration })).concat(this.outside);
    for (const { id, exploration } of all) {
      for (const { goal, steps } of exploration.paths) {
        if (goal.type === 'data') put(steps.length === 1 && steps[0]?.technique === 'read-data' ? direct : indirect, goal.resource, id);
        else for (const r of this.env.resources.values()) if (r.accountId === goal.account && DATA_ACCESS[r.type]) put(steps.length ? indirect : direct, r.arn, id);
      }
    }
    return [...this.env.resources.values()].map((r) => {
      const readers = direct.get(r.arn) ?? new Set();
      return {
        arn: r.arn, name: r.name, type: r.type, account: r.accountId, sensitivity: r.sensitivity,
        internetFacing: r.internetFacing, role: r.role, kmsKey: r.kmsKey,
        readers: [...readers].sort(),
        reachableBy: [...(indirect.get(r.arn) ?? [])].filter((x) => !readers.has(x)).sort(),
      };
    });
  }
}

// -------------------------------------------------------------------- text

const percent = (part: number, whole: number): string => (whole === 0 ? '0%' : part === whole ? '100%' : `${Math.min(99, Math.round((part / whole) * 100))}%`);

const keysOf = (grants: readonly StatementHit[]): string => [...new Set(grants.map((g) => statementKey(g.statement)))].sort().join(',');

export function uniqueStatements(hits: readonly StatementHit[]): StatementView[] {
  const seen = new Map<string, StatementView>();
  for (const h of hits) {
    const key = `${h.layer}|${statementKey(h.statement)}`;
    if (!seen.has(key)) seen.set(key, statementView(h));
  }
  return [...seen.values()];
}

/** One sentence for a path: who does what, in order. */
function narrate(steps: readonly Step[], name: (id: string) => string): string {
  const clauses = steps.map((s) => {
    const verb = TECHNIQUES[s.technique].name.toLowerCase();
    const target = s.target === s.actor ? 'itself' : name(s.target);
    return `${verb} (${target})`;
  });
  return `${name((steps[0] as Step).actor)} can ${clauses.join(', then ')}.`;
}
