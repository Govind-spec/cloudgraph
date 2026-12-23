import {
  answer, applyEdits, baseState, buildGraph, checkView, compare, expandAction, findAction, ingest, inspect, larkspurPay, levelOf, nameOf, optionsFor,
  parseEnvironment, plan, RULES, SCENARIOS, statementView, type Environment, type Inspection, type Part, type Subject,
} from '@cloudgraph/engine';
import type { AccessQuery, Answer, AnswerPart, Api, EditablePolicy, Loaded, Request, Response, Source } from './protocol.ts';

let current: Inspection | null = null;
let active = 0;

const loaded = (): Inspection => {
  if (!current) throw new Error('No environment has been loaded yet.');
  return current;
};

const read = (source: Source): Environment => {
  if (source.type === 'text') return parseEnvironment(source.text);
  if (source.type === 'demo') return ingest(larkspurPay());
  const scenario = SCENARIOS.find((s) => s.id === source.id);
  if (!scenario) throw new Error(`There is no scenario "${source.id}".`);
  return ingest(scenario[source.version]);
};

const api: Api = {
  load(source): Loaded {
    const next = inspect(read(source)); // the old environment stays usable when this fails
    current = next;
    return {
      analysis: next.analysis, graph: buildGraph(next), level: levelOf(next.analysis), rules: RULES, policies: editable(next.env),
      scenarios: SCENARIOS.map(({ id, title, lesson, difference }) => ({ id, title, lesson, difference })),
    };
  },
  query({ who, action, resource, context }: AccessQuery): Answer {
    const { env, engine } = loaded();
    const { verdict, requirements, request, decrypt } = answer({ env, engine }, { subject: subject(env, who), action, resource, context });
    const part = ({ decision, layers }: Part): AnswerPart => ({
      check: checkView(decision), conflict: decision.code === 'CONDITIONS_CONFLICT',
      layers: layers.map((l) => ({ ...l, statements: l.statements.map(statementView) })),
    });
    return { verdict, requirements, known: findAction(action) !== undefined, ...part(request), decrypt: decrypt && part(decrypt) };
  },
  suggestActions(text) {
    const clean = text.trim().toLowerCase();
    if (!/^[a-z0-9-]+:[a-z0-9]*$/.test(clean)) return [];
    return expandAction(`${clean}*`).slice(0, 40).map(({ id, level }) => ({ id, level }));
  },
  options(id) {
    const at = loaded();
    const finding = at.analysis.findings.find((f) => f.id === id);
    return finding ? optionsFor(at, finding) : [];
  },
  plan() {
    const id = active;
    return plan(loaded(), (_, __, label) => post({ id, type: 'progress', label }));
  },
  compare(edits) {
    const at = loaded();
    return compare(at, inspect(applyEdits(at.env, edits)));
  },
};

function subject(env: Environment, who: string): Subject {
  if (who === 'external:anonymous') return { type: 'anonymous' };
  if (who.startsWith('external:account:')) return { type: 'external', accountId: who.slice('external:account:'.length) };
  const principal = env.principals.get(who);
  if (!principal) throw new Error('Choose an identity from the list.');
  return { type: 'principal', state: baseState(principal) };
}

function editable(env: Environment): EditablePolicy[] {
  const result: EditablePolicy[] = [];
  for (const p of env.principals.values()) {
    if (p.serviceLinked) continue;
    for (const i of p.inline) result.push({ id: i.ref.id, name: i.ref.name, owner: nameOf(env, p.arn), kind: 'inline policy', document: i.document });
    if (p.trust) result.push({ id: p.trust.ref.id, name: 'Trust policy', owner: nameOf(env, p.arn), kind: 'trust policy', document: p.trust.document });
  }
  for (const g of env.groups.values()) for (const i of g.inline) result.push({ id: i.ref.id, name: i.ref.name, owner: `group ${g.name}`, kind: 'group policy', document: i.document });
  for (const m of env.managedPolicies.values()) {
    const document = m.versions.find((v) => v.id === m.defaultVersionId)?.document;
    if (m.awsManaged || !document) continue;
    const users = [...env.principals.values()].filter((p) => p.attached.includes(m.arn) || p.boundary === m.arn || p.groups.some((g) => env.groups.get(g)?.attached.includes(m.arn))).length;
    result.push({ id: m.arn, name: m.name, owner: `used by ${users} ${users === 1 ? 'identity' : 'identities'}`, kind: 'managed policy', document });
  }
  const guardrails = new Map([...env.accounts.values()].flatMap((a) => [...a.scps, ...a.rcps]).flatMap((l) => l.policies).map((p) => [p.ref.id, p]));
  for (const p of guardrails.values()) result.push({ id: p.ref.id, name: p.ref.name, owner: 'organization', kind: p.ref.kind === 'scp' ? 'service control policy' : 'resource control policy', document: p.document });
  for (const r of env.resources.values()) if (r.policy) result.push({ id: r.policy.ref.id, name: r.name, owner: r.type, kind: 'resource policy', document: r.policy.document });
  return result.sort((a, b) => a.owner.localeCompare(b.owner) || a.name.localeCompare(b.name));
}

const post = (message: Response): void => self.postMessage(message);

self.onmessage = ({ data }: MessageEvent<Request>) => {
  active = data.id;
  try {
    const method = api[data.method] as (...args: unknown[]) => unknown;
    post({ id: data.id, type: 'result', value: method(...data.args) });
  } catch (error) {
    post({ id: data.id, type: 'error', message: error instanceof Error ? error.message : String(error) });
  }
};
