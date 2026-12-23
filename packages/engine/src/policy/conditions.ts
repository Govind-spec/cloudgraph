import { and, MAYBE, NO, tri, YES, type Tri } from './logic.ts';
import { covers, intersect, literalPattern, memberIgnoringCase, sample, type Pattern } from './pattern.ts';
import { compileTemplate, resolveTemplate, type Template } from './template.ts';
import type { ContextView } from './context.ts';
import { containsIp, hostsOf, parseCidr } from './ip.ts';

type Family = 'string' | 'stringcase' | 'like' | 'arn' | 'numeric' | 'date' | 'bool' | 'binary' | 'ip' | 'null';
type Comparison = 'eq' | 'lt' | 'le' | 'gt' | 'ge';

/** One `operator: { key: values }` entry of a Condition block. */
export interface Predicate {
  operator: string;
  /** As written in the policy, for display. */
  keyName: string;
  /** Lower case, for lookup. */
  key: string;
  values: string[];
  family: Family;
  comparison: Comparison;
  negated: boolean;
  ifExists: boolean;
  quantifier: 'all' | 'any' | null;
  templates: Template[];
}

const OPERATORS: Record<string, [Family, Comparison, boolean]> = {
  stringequals: ['string', 'eq', false],
  stringnotequals: ['string', 'eq', true],
  stringequalsignorecase: ['stringcase', 'eq', false],
  stringnotequalsignorecase: ['stringcase', 'eq', true],
  stringlike: ['like', 'eq', false],
  stringnotlike: ['like', 'eq', true],
  arnequals: ['arn', 'eq', false],
  arnlike: ['arn', 'eq', false],
  arnnotequals: ['arn', 'eq', true],
  arnnotlike: ['arn', 'eq', true],
  numericequals: ['numeric', 'eq', false],
  numericnotequals: ['numeric', 'eq', true],
  numericlessthan: ['numeric', 'lt', false],
  numericlessthanequals: ['numeric', 'le', false],
  numericgreaterthan: ['numeric', 'gt', false],
  numericgreaterthanequals: ['numeric', 'ge', false],
  dateequals: ['date', 'eq', false],
  datenotequals: ['date', 'eq', true],
  datelessthan: ['date', 'lt', false],
  datelessthanequals: ['date', 'le', false],
  dategreaterthan: ['date', 'gt', false],
  dategreaterthanequals: ['date', 'ge', false],
  bool: ['bool', 'eq', false],
  binaryequals: ['binary', 'eq', false],
  ipaddress: ['ip', 'eq', false],
  notipaddress: ['ip', 'eq', true],
  null: ['null', 'eq', false],
};

export function compileConditions(
  block: Record<string, Record<string, unknown>> | undefined,
  variables: boolean,
  where: string,
): Predicate[] {
  const predicates: Predicate[] = [];
  for (const [operator, entries] of Object.entries(block ?? {})) {
    let name = operator.toLowerCase();
    let quantifier: Predicate['quantifier'] = null;
    if (name.startsWith('forallvalues:')) [quantifier, name] = ['all', name.slice(13)];
    else if (name.startsWith('foranyvalue:')) [quantifier, name] = ['any', name.slice(12)];
    const ifExists = name.endsWith('ifexists');
    if (ifExists) name = name.slice(0, -8);
    const spec = OPERATORS[name];
    if (!spec) throw new Error(`${where}: unknown condition operator "${operator}"`);
    const [family, comparison, negated] = spec;
    for (const [keyName, value] of Object.entries(entries)) {
      const values = (Array.isArray(value) ? value : [value]).map(String);
      const mode = family === 'like' ? 'text' : family === 'arn' ? 'arn' : 'literal';
      const supportsVariables = variables && ['string', 'stringcase', 'like', 'arn', 'bool'].includes(family);
      predicates.push({
        operator,
        keyName,
        key: keyName.toLowerCase(),
        values,
        family,
        comparison,
        negated,
        ifExists,
        quantifier,
        templates: values.map((v) => compileTemplate(v, mode, supportsVariables)),
      });
    }
  }
  return predicates;
}

/** All predicates of a Condition block are ANDed. */
export function evaluateConditions(predicates: readonly Predicate[], context: ContextView): Tri {
  let result: Tri = YES;
  for (const p of predicates) {
    result = and(result, evaluatePredicate(p, context));
    if (result === NO) return NO;
  }
  return result;
}

export function evaluatePredicate(p: Predicate, context: ContextView): Tri {
  const actual = context.lookup(p.key);
  if (p.family === 'null') {
    if (actual === undefined) return MAYBE;
    const absent = actual === null || actual.length === 0;
    return tri(p.values.some((v) => (v.toLowerCase() === 'true') === absent));
  }
  if (actual === undefined) return MAYBE;
  if (actual === null || actual.length === 0) {
    if (p.ifExists || p.quantifier === 'all') return YES;
    if (p.quantifier === 'any') return NO;
    return tri(p.negated); // "StringNotEquals" and friends hold when there is nothing to compare
  }

  let unknown = false;
  const patterns: Pattern[] = [];
  for (const t of p.templates) {
    const resolved = resolveTemplate(t, context);
    if (resolved === 'unknown') unknown = true;
    else if (resolved) patterns.push(resolved);
  }
  const hit = (value: string): Tri =>
    patterns.some((pattern) => compare(p, value, pattern)) ? YES : unknown ? MAYBE : NO;

  let result: Tri;
  if (p.quantifier === 'all') {
    result = actual.map((v) => (p.negated ? flip(hit(v)) : hit(v))).reduce<Tri>((a, b) => (a < b ? a : b), YES);
  } else if (p.quantifier === 'any') {
    result = actual.map((v) => (p.negated ? flip(hit(v)) : hit(v))).reduce<Tri>((a, b) => (a > b ? a : b), NO);
  } else {
    const any = actual.map(hit).reduce<Tri>((a, b) => (a > b ? a : b), NO);
    result = p.negated ? flip(any) : any;
  }
  return result;
}

const flip = (t: Tri): Tri => (2 - t) as Tri;

function compare(p: Predicate, actual: string, pattern: Pattern): boolean {
  switch (p.family) {
    case 'string':
    case 'like':
    case 'binary':
      return covers(pattern, literalPattern(actual));
    case 'stringcase':
    case 'bool':
      return sample(pattern).toLowerCase() === actual.toLowerCase();
    case 'arn':
      // Each of the six components is compared separately, so a trailing `*` cannot swallow a colon
      // before the resource part. Requiring as many colons as the pattern has is equivalent.
      return arnComponentsMatch(pattern, actual);
    case 'numeric':
      return ordered(p.comparison, Number(actual), Number(sample(pattern)));
    case 'date':
      return ordered(p.comparison, parseDate(actual), parseDate(sample(pattern)));
    case 'ip': {
      const cidr = parseCidr(sample(pattern));
      return cidr !== null && containsIp(cidr, actual);
    }
    case 'null':
      return false;
  }
}

function arnComponentsMatch(pattern: Pattern, actual: string): boolean {
  const split = (tokens: Pattern): Pattern[] => {
    const parts: number[][] = [[]];
    for (const t of tokens) {
      if (t === 58 && parts.length < 6) parts.push([]);
      else (parts[parts.length - 1] as number[]).push(t);
    }
    return parts;
  };
  const expected = split(pattern);
  const value = split(literalPattern(actual));
  if (expected.length === 1) return covers(expected[0] as Pattern, literalPattern(actual)); // "*"
  return expected.length === value.length && expected.every((part, i) => covers(part, value[i] as Pattern));
}

function ordered(comparison: Comparison, actual: number, expected: number): boolean {
  if (Number.isNaN(actual) || Number.isNaN(expected)) return false;
  switch (comparison) {
    case 'eq':
      return actual === expected;
    case 'lt':
      return actual < expected;
    case 'le':
      return actual <= expected;
    case 'gt':
      return actual > expected;
    case 'ge':
      return actual >= expected;
  }
}

/** ISO 8601 or epoch seconds, returned as epoch seconds. */
function parseDate(value: string): number {
  return /^-?\d+(\.\d+)?$/.test(value) ? Number(value) : Date.parse(value) / 1000;
}

/** What to put in place of a `*`. Several choices, because a Deny may exclude the obvious one. */
const FILLS = ['cloudgraph', '', 'zq0'];
const MAX_PAIRED = 10;

/**
 * Values of one context key worth trying when looking for a request that satisfies a set of
 * policies: a member of every class of values that the given predicates (all on the same key) can
 * tell apart, including the overlaps between classes. `domain` limits them to values the key can have.
 */
export function candidateValues(predicates: readonly Predicate[], context: ContextView, domain?: readonly Pattern[]): string[] {
  const values = new Set<string>();
  const add = (pattern: Pattern): void => {
    const possible = domain ? domain.map((d) => intersect(pattern, d)) : [pattern];
    for (const p of possible) if (p) for (const fill of FILLS) values.add(sample(p, fill));
  };
  const patterns: Pattern[] = [];
  const caseless: string[] = [];

  for (const p of predicates) {
    for (const template of p.templates) {
      const pattern = resolveTemplate(template, context);
      if (!pattern || pattern === 'unknown') continue;
      const text = sample(pattern);
      switch (p.family) {
        case 'null':
          break;
        case 'bool':
          values.add('true').add('false');
          break;
        case 'numeric':
          for (const n of [0, -1, 1]) values.add(String(Number(text) + n));
          break;
        case 'date':
          for (const n of [0, -1, 1]) values.add(String(parseDate(text) + n));
          break;
        case 'ip':
          hostsOf(text).forEach((host) => values.add(host));
          break;
        case 'stringcase':
          values.add(text);
          caseless.push(text);
          break;
        default:
          add(pattern);
          patterns.push(pattern);
      }
    }
  }
  if (patterns.length <= MAX_PAIRED) {
    patterns.forEach((a, i) => {
      for (const b of patterns.slice(i + 1)) {
        const both = intersect(a, b);
        if (both) add(both);
      }
      for (const text of caseless) {
        const member = memberIgnoringCase(a, text);
        if (member !== null) values.add(member);
      }
    });
  }
  return [...values].filter((v) => !domain || domain.some((d) => covers(d, literalPattern(v))));
}
