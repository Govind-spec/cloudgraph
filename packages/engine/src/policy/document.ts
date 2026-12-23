import { parsePattern, covers, literalPattern, type Pattern } from './pattern.ts';
import { compileConditions, type Predicate } from './conditions.ts';
import { compileTemplate, type Template } from './template.ts';

/** Policy JSON exactly as AWS returns it. */
export interface PolicyDocument {
  Version?: string;
  Id?: string;
  Statement: RawStatement | RawStatement[];
}

export type PrincipalElement = '*' | Record<string, string | string[]>;

export interface RawStatement {
  Sid?: string;
  Effect: 'Allow' | 'Deny';
  Action?: string | string[];
  NotAction?: string | string[];
  Resource?: string | string[];
  NotResource?: string | string[];
  Principal?: PrincipalElement;
  NotPrincipal?: PrincipalElement;
  Condition?: Record<string, Record<string, string | number | boolean | (string | number | boolean)[]>>;
}

export type PolicyKind = 'identity' | 'managed' | 'boundary' | 'resource' | 'trust' | 'scp' | 'rcp';

/** Identifies a policy inside an environment, independent of the analysis that uses it. */
export interface PolicyRef {
  /** Stable key: the ARN of a managed policy, or `<owner arn>|<policy name>` for inline and attached-to-one policies. */
  id: string;
  name: string;
  kind: PolicyKind;
  /** The principal, group or resource the policy lives on. Empty for managed policies and SCPs. */
  owner?: string;
}

export interface PrincipalMatcher {
  any: boolean;
  aws: string[];
  service: string[];
  federated: string[];
}

export interface Statement {
  policy: PolicyRef;
  index: number;
  sid: string | undefined;
  effect: 'Allow' | 'Deny';
  actions: Pattern[] | null;
  notActions: Pattern[] | null;
  resources: Template[] | null;
  notResources: Template[] | null;
  principals: PrincipalMatcher | null;
  notPrincipals: PrincipalMatcher | null;
  conditions: Predicate[];
  raw: RawStatement;
}

export const asArray = <T>(value: T | T[] | undefined | null): T[] =>
  value === undefined || value === null ? [] : Array.isArray(value) ? value : [value];

export class PolicyError extends Error {
  override name = 'PolicyError';
}

/** A parsed policy, with an index from action to the statements that mention it. */
export class CompiledPolicy {
  readonly ref: PolicyRef;
  readonly document: PolicyDocument;
  readonly statements: readonly Statement[];
  private readonly byAction = new Map<string, readonly Statement[]>();

  constructor(ref: PolicyRef, document: PolicyDocument) {
    this.ref = ref;
    this.document = document;
    this.statements = parseStatements(ref, document);
  }

  /** Statements whose Action/NotAction element matches. `action` must be lower case. */
  forAction(action: string): readonly Statement[] {
    let found = this.byAction.get(action);
    if (!found) {
      const literal = literalPattern(action);
      found = this.statements.filter((s) =>
        s.actions
          ? s.actions.some((p) => covers(p, literal))
          : !(s.notActions as Pattern[]).some((p) => covers(p, literal)),
      );
      this.byAction.set(action, found);
    }
    return found;
  }
}

function parseStatements(ref: PolicyRef, document: PolicyDocument): Statement[] {
  if (!document || typeof document !== 'object' || !('Statement' in document)) {
    throw new PolicyError(`${ref.name}: not a policy document (no Statement element)`);
  }
  // Policy variables only exist in policy language version 2012-10-17; before that they are literal text.
  const variables = document.Version === '2012-10-17';
  return asArray(document.Statement).map((raw, index) => {
    const where = `${ref.name}, statement ${raw?.Sid ?? index}`;
    if (!raw || typeof raw !== 'object') throw new PolicyError(`${where}: statement is not an object`);
    if (raw.Effect !== 'Allow' && raw.Effect !== 'Deny') {
      throw new PolicyError(`${where}: Effect must be "Allow" or "Deny"`);
    }
    if ((raw.Action === undefined) === (raw.NotAction === undefined)) {
      throw new PolicyError(`${where}: exactly one of Action and NotAction is required`);
    }
    if (raw.Resource !== undefined && raw.NotResource !== undefined) {
      throw new PolicyError(`${where}: Resource and NotResource cannot be combined`);
    }
    for (const name of ['Action', 'NotAction', 'Resource', 'NotResource'] as const) {
      if (!asArray<unknown>(raw[name]).every((v) => typeof v === 'string')) throw new PolicyError(`${where}: ${name} must be text or a list of texts`);
    }
    const actionPatterns = (v: string | string[] | undefined): Pattern[] | null =>
      v === undefined ? null : asArray(v).map((a) => parsePattern(a.toLowerCase(), 'text'));
    const arnTemplates = (v: string | string[] | undefined): Template[] | null =>
      v === undefined ? null : asArray(v).map((r) => compileTemplate(r, 'arn', variables));
    return {
      policy: ref,
      index,
      sid: raw.Sid,
      effect: raw.Effect,
      actions: actionPatterns(raw.Action),
      notActions: actionPatterns(raw.NotAction),
      resources: arnTemplates(raw.Resource),
      notResources: arnTemplates(raw.NotResource),
      principals: parsePrincipal(raw.Principal, where),
      notPrincipals: parsePrincipal(raw.NotPrincipal, where),
      conditions: compileConditions(raw.Condition, variables, where),
      raw,
    };
  });
}

function parsePrincipal(element: PrincipalElement | undefined, where: string): PrincipalMatcher | null {
  if (element === undefined) return null;
  if (element === '*') return { any: true, aws: [], service: [], federated: [] };
  if (!element || typeof element !== 'object' || !Object.values(element).every((v) => asArray(v).every((x) => typeof x === 'string'))) {
    throw new PolicyError(`${where}: Principal must be "*" or an object with names`);
  }
  const aws = asArray(element['AWS']);
  return {
    any: aws.includes('*'),
    aws: aws.filter((a) => a !== '*'),
    service: asArray(element['Service']),
    federated: asArray(element['Federated']),
  };
}

export const statementKey = (s: Pick<Statement, 'policy' | 'index'>): string => `${s.policy.id}#${s.index}`;

export function statementLabel(s: Pick<Statement, 'policy' | 'index' | 'sid'>): string {
  return `${s.policy.name} › ${s.sid ?? `statement ${s.index + 1}`}`;
}
