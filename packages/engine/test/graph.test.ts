import { describe, expect, it } from 'vitest';
import { buildGraph, ingest, inspect, larkspurPay, SCENARIOS, type Graph } from '../src/index.ts';

const inspection = inspect(ingest(larkspurPay()));
const graph = buildGraph(inspection);
const name = new Map(graph.nodes.map((n) => [n.id, n.name]));
const edge = (g: Graph, from: string, to: string) => g.edges.find((e) => g.nodes.find((n) => n.id === e.from)?.name === from && g.nodes.find((n) => n.id === e.to)?.name === to);

describe('graph', () => {
  it('has no dangling edges, no duplicates and no loops', () => {
    for (const e of graph.edges) {
      expect(name.has(e.from) && name.has(e.to)).toBe(true);
      expect(e.from).not.toBe(e.to);
    }
    expect(new Set(graph.edges.map((e) => `${e.from} ${e.to}`)).size).toBe(graph.edges.length);
    expect(new Set(graph.nodes.map((n) => n.id)).size).toBe(graph.nodes.length);
  });

  it('draws every path of every finding without a gap', () => {
    for (const environment of [inspection, ...SCENARIOS.map((s) => inspect(ingest(s.vulnerable)))]) {
      const g = buildGraph(environment);
      const nodes = new Set(g.nodes.map((n) => n.id));
      for (const f of environment.analysis.findings) {
        const marked = g.edges.filter((e) => e.findings.includes(f.id));
        for (const entry of f.entryPoints) {
          // Follows marked edges from the entry point. Every identity that acts on the path has to be reached.
          const reached = new Set([entry.id]);
          for (const id of reached) for (const e of marked) if (e.from === id) reached.add(e.to);
          for (const s of [...entry.lead, ...f.steps.slice(1)]) if (nodes.has(s.actor)) expect(reached, `${f.title}, from ${entry.name}`).toContain(s.actor);
        }
      }
    }
  });

  it('continues a path as the identity behind a workload or a stored key', () => {
    expect(edge(graph, 'legacy/ci-aws-keys', 'ci-legacy')).toMatchObject({ kind: 'runs-as' });
    expect(edge(graph, 'legacy/ci-aws-keys', 'ci-legacy')?.findings.length).toBeGreaterThan(0);
    expect(edge(graph, 'ops-bastion host', 'ops-bastion')?.findings.length).toBeGreaterThan(0);
  });

  it('separates what was granted on purpose from what was not', () => {
    expect(edge(graph, 'github-actions-deploy', 'payments-deploy')?.kind).toBe('assume');
    expect(edge(graph, 'payments-deploy', 'payments-cfn-exec')?.kind).toBe('escalate');
  });

  it('marks the way in for every exposure', () => {
    for (const environment of [inspection, ...SCENARIOS.map((s) => inspect(ingest(s.vulnerable)))]) {
      const g = buildGraph(environment);
      const nodes = new Set(g.nodes.map((n) => n.id));
      for (const f of environment.analysis.findings.filter((x) => x.rule.startsWith('EXP') && nodes.has(x.subjects[0] ?? ''))) {
        expect(f.outsiders.length, f.title).toBeGreaterThan(0);
        for (const o of f.outsiders) expect(g.edges.find((e) => e.from === o && e.to === f.subjects[0])?.findings, f.title).toContain(f.id);
      }
    }
    expect(edge(graph, 'Anyone on the internet', 'larkspur-support-uploads')?.findings).toHaveLength(1);
    expect(edge(graph, 'Anyone on the internet', 'larkspur-developer-docs')?.findings).toEqual([]);
  });

  it('links public data to anonymous only', () => {
    const readers = graph.edges.filter((e) => name.get(e.to) === 'larkspur-support-uploads' && e.from.startsWith('external')).map((e) => name.get(e.from));
    expect(readers).toEqual(['Anyone on the internet']);
  });
});
