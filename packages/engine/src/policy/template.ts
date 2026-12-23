import {
  concatPatterns,
  literalPattern,
  parsePattern,
  type Pattern,
  type PatternMode,
} from './pattern.ts';
import type { ContextView } from './context.ts';

/** `${aws:username}` or `${aws:PrincipalTag/team, 'none'}` */
const VARIABLE = /\$\{([^}]*)\}/g;

interface Variable {
  key: string;
  fallback: string | null;
}

/** A pattern that may contain IAM policy variables. */
export interface Template {
  source: string;
  /** Set when the template has no variables, which is the common case. */
  fixed: Pattern | null;
  parts: (Pattern | Variable)[];
  /** Lower-case context keys the template depends on. */
  keys: string[];
}

export const isVariable = (part: Pattern | Variable): part is Variable => 'key' in part;

export function compileTemplate(source: string, mode: PatternMode | 'literal', variables: boolean): Template {
  const parse = (s: string): Pattern => (mode === 'literal' ? literalPattern(s) : parsePattern(s, mode));
  if (!variables || !source.includes('${')) {
    return { source, fixed: parse(source), parts: [], keys: [] };
  }
  const parts: (Pattern | Variable)[] = [];
  const keys: string[] = [];
  let cursor = 0;
  for (const match of source.matchAll(VARIABLE)) {
    const before = source.slice(cursor, match.index);
    if (before) parts.push(parse(before));
    cursor = match.index + match[0].length;
    const body = (match[1] as string).trim();
    if (body === '*' || body === '?' || body === '$') {
      parts.push(literalPattern(body)); // ${*}, ${?} and ${$} are escapes
      continue;
    }
    const withDefault = /^([^,]+),\s*'([^']*)'$/.exec(body);
    const key = (withDefault ? (withDefault[1] as string) : body).trim().toLowerCase();
    parts.push({ key, fallback: withDefault ? (withDefault[2] as string) : null });
    keys.push(key);
  }
  if (cursor < source.length) parts.push(parse(source.slice(cursor)));
  if (keys.length === 0) return { source, fixed: concatPatterns(parts as Pattern[]), parts: [], keys };
  return { source, fixed: null, parts, keys };
}

/**
 * Substitutes variables. Returns `null` when a variable has no value (the element then
 * matches nothing) and `'unknown'` when its value is not known to the analysis.
 * Substituted values are literal: a `*` inside a tag value is not a wildcard.
 */
export function resolveTemplate(template: Template, context: ContextView): Pattern | null | 'unknown' {
  if (template.fixed) return template.fixed;
  const parts: Pattern[] = [];
  for (const part of template.parts) {
    if (!isVariable(part)) {
      parts.push(part);
      continue;
    }
    const value = context.lookup(part.key);
    if (value === undefined) return 'unknown';
    if (value === null || value.length !== 1) {
      if (part.fallback === null) return null;
      parts.push(literalPattern(part.fallback));
    } else {
      parts.push(literalPattern(value[0] as string));
    }
  }
  return concatPatterns(parts);
}
