import type { Step } from '../attack/engine.ts';
import { subjectId } from '../attack/engine.ts';
import { DATA_ACCESS, TECHNIQUES, type TechniqueId } from '../attack/techniques.ts';
import type { Inspection } from '../findings/analyze.ts';
import { nameOf } from '../findings/names.ts';
import { outsiders } from '../findings/outsiders.ts';
import type { AdminLevel } from '../attack/engine.ts';
import type { Sensitivity } from '../model/types.ts';

export interface GraphNode {
  id: string;
  name: string;
  kind: 'outsider' | 'user' | 'role' | 'data' | 'workload';
  /** Resource type, for example `s3:bucket`. Null for identities. */
  type: string | null;
  account: string | null;
  admin: AdminLevel;
  authorizedAdmin: boolean;
  sensitivity: Sensitivity | null;
  internetFacing: boolean;
  /** Score of the worst finding this node takes part in. */
  risk: number;
  /** Techniques by which an identity raises its own permissions. */
  self: TechniqueId[];
}

export interface GraphEdge {
  id: string;
  from: string;
  to: string;
  /** `assume` was granted on purpose, `escalate` is a side effect of other permissions, `read` ends at data. `runs-as` also stands for stored credentials. */
  kind: 'assume' | 'escalate' | 'read' | 'runs-as';
  techniques: { id: TechniqueId; name: string; conditional: boolean; gain: string }[];
  /** Findings that this edge is part of: a step of an attack path, or an outsider who gets in. */
  findings: string[];
}

export interface Graph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

/** Everything each identity can do in one step. Administrators are drawn without outgoing edges inside their account, as they reach everything there. */
export function buildGraph({ env, engine, analysis }: Inspection): Graph {
  const nodes = new Map<string, GraphNode>();
  const edges = new Map<string, GraphEdge>();
  const node = (id: string, fields: Pick<GraphNode, 'kind'> & Partial<GraphNode>): void => {
    if (nodes.has(id)) return;
    nodes.set(id, {
      id, name: nameOf(env, id), type: null, account: null, admin: 'none', authorizedAdmin: false,
      sensitivity: null, internetFacing: false, risk: 0, self: [], ...fields,
    });
  };
  const link = (from: string, to: string, kind: GraphEdge['kind']): GraphEdge => {
    const id = `${from}→${to}`;
    let edge = edges.get(id);
    if (!edge) edges.set(id, (edge = { id, from, to, kind, techniques: [], findings: [] }));
    else if (kind === 'escalate' || (kind === 'read' && edge.kind === 'runs-as')) edge.kind = kind;
    return edge;
  };

  for (const p of analysis.principals) node(p.arn, { kind: p.kind, account: p.account, admin: p.admin, authorizedAdmin: p.authorizedAdmin });
  for (const r of env.resources.values()) {
    const data = DATA_ACCESS[r.type] !== undefined;
    if (!data && !r.role) continue;
    node(r.arn, { kind: data ? 'data' : 'workload', type: r.type, account: r.accountId, sensitivity: data ? r.sensitivity : null, internetFacing: r.internetFacing });
    if (r.role && nodes.has(r.role)) link(r.arn, r.role, 'runs-as');
    for (const owner of r.credentialsFor) if (nodes.has(owner)) link(r.arn, owner, 'runs-as');
  }

  const draw = (from: string, step: Step): void => {
    const technique = TECHNIQUES[step.technique];
    if (step.target === from) {
      const self = nodes.get(from)?.self;
      if (self && !self.includes(step.technique)) self.push(step.technique);
      return;
    }
    if (!nodes.has(step.target)) return; // policies, groups and roles that do not exist yet
    const kind = step.technique === 'read-data' ? 'read' : step.technique.startsWith('assume-role') && step.sanctioned ? 'assume' : 'escalate';
    const edge = link(from, step.target, kind);
    if (!edge.techniques.some((t) => t.id === step.technique)) {
      edge.techniques.push({ id: step.technique, name: technique.name, conditional: step.requirements.length > 0, gain: step.gain });
    }
  };
  for (const p of analysis.principals) {
    const principal = env.principals.get(p.arn);
    if (principal) for (const step of engine.moves(engine.initialState(principal))) draw(p.arn, step);
  }
  const open = new Set([...env.resources.values()].filter((r) => engine.readChecks({ type: 'anonymous' }, r)));
  for (const subject of outsiders(env)) {
    const id = subjectId(subject);
    const steps = [...engine.explore(subject).nodes.values()].flatMap((n) => (n.derivation?.type === 'move' && subjectId(n.derivation.from.subject) === id ? [n.derivation.step] : []));
    // A token of an identity provider is good for assuming a role and nothing else. Public data is drawn once.
    const readable = subject.type === 'anonymous' ? [...open] : subject.type === 'external' ? [...env.resources.values()].filter((r) => !open.has(r) && engine.readChecks(subject, r)) : [];
    if (!steps.length && !readable.length) continue;
    node(id, { kind: 'outsider' });
    for (const step of steps) draw(id, step);
    for (const r of readable) link(id, r.arn, 'read');
  }

  const raise = (id: string, score: number): void => {
    const n = nodes.get(id);
    if (n) n.risk = Math.max(n.risk, score);
  };
  const behind = new Map<string, GraphEdge[]>();
  for (const edge of edges.values()) if (edge.kind === 'runs-as') behind.set(edge.from, [...(behind.get(edge.from) ?? []), edge]);
  for (const f of analysis.findings) {
    const mark = (edge: GraphEdge | undefined): void => {
      if (edge && !edge.findings.includes(f.id)) edge.findings.push(f.id);
    };
    for (const s of f.subjects) {
      raise(s, f.risk.score);
      if (nodes.has(s)) for (const o of f.outsiders) {
        node(o, { kind: 'outsider' });
        raise(o, f.risk.score);
        mark(edges.get(`${o}→${s}`) ?? link(o, s, 'escalate'));
      }
    }
    for (const entry of f.entryPoints) {
      raise(entry.id, entry.score);
      const subjectStep = f.subjects.includes(entry.id) && f.steps[0]?.actor !== entry.id ? f.steps.map((s) => ({ ...s, actor: s.actor === f.steps[0]?.actor ? entry.id : s.actor })) : f.steps;
      const path = [...entry.lead, ...subjectStep];
      path.forEach((s, i) => {
        mark(edges.get(`${s.actor}→${s.target}`));
        // Taking over a workload, or finding a key, continues as the identity behind it.
        const next = path[i + 1]?.actor;
        if (next) { if (next !== s.target) mark(edges.get(`${s.target}→${next}`)); }
        else if (s.technique !== 'read-data') for (const edge of behind.get(s.target) ?? []) mark(edge);
      });
    }
  }
  return { nodes: [...nodes.values()], edges: [...edges.values()] };
}
