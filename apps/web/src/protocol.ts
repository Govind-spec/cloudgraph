/** Messages between the page and the worker that holds the engine. */
import type { Analysis, CheckView, Comparison, Edit, Graph, LayerName, Plan, PlannedFix, PolicyDocument, RiskLevel, Rule, RuleId, StatementView } from '@cloudgraph/engine';

export type Source =
  | { type: 'demo' }
  | { type: 'scenario'; id: string; version: 'vulnerable' | 'safe' }
  | { type: 'text'; text: string };

export interface ScenarioInfo {
  id: string;
  title: string;
  lesson: string;
  difference: string;
}

export interface EditablePolicy {
  id: string;
  name: string;
  /** Who it belongs to, or how many identities use it. */
  owner: string;
  kind: string;
  document: PolicyDocument;
}

export interface Loaded {
  analysis: Analysis;
  graph: Graph;
  level: RiskLevel;
  rules: Record<RuleId, Rule>;
  policies: EditablePolicy[];
  scenarios: ScenarioInfo[];
}

export interface LayerView {
  layer: LayerName | 'explicit-deny';
  title: string;
  outcome: 'pass' | 'fail' | 'conditional' | 'not-applicable';
  detail: string;
  statements: StatementView[];
}

export interface AccessQuery {
  who: string;
  action: string;
  resource: string;
  context: Record<string, string>;
}

export interface AnswerPart {
  check: CheckView;
  conflict: boolean;
  layers: LayerView[];
}

export interface Answer extends AnswerPart {
  /** For the call as a whole, including decryption. */
  verdict: CheckView['verdict'];
  requirements: CheckView['requirements'];
  known: boolean;
  decrypt: AnswerPart | null;
}

export interface Api {
  load(source: Source): Loaded;
  query(query: AccessQuery): Answer;
  suggestActions(text: string): { id: string; level: string }[];
  options(finding: string): (PlannedFix & { solves: boolean })[];
  plan(): Plan;
  compare(edits: Edit[]): Comparison;
}

export type Method = keyof Api;
export interface Request { id: number; method: Method; args: unknown[] }
export type Response =
  | { id: number; type: 'progress'; label: string }
  | { id: number; type: 'result'; value: unknown }
  | { id: number; type: 'error'; message: string };
