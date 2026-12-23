/**
 * Wildcard pattern algebra for IAM.
 *
 * IAM needs more than "does this string match this glob". Attack-path analysis asks
 * questions about resources that do not exist yet ("can this role create *some*
 * Lambda function?"), which are questions about sets. So patterns are parsed into
 * tokens, and three operations are defined over them:
 *
 *   matches(p, s)     s ∈ L(p)
 *   covers(p, q)      L(q) ⊆ L(p)
 *   intersect(p, q)   a pattern for a non-empty part of L(p) ∩ L(q), or null
 *
 * Matching and intersection run in O(|p|·|q|) without regular expressions, so a hostile
 * policy document cannot trigger catastrophic backtracking.
 *
 * ARN semantics (IAM User Guide, "Using wildcards in resource ARNs"): a wildcard is
 * confined to its colon-delimited segment, except that a `*` that is the last
 * character of a segment "can expand to match beyond the colon boundaries".
 */

/** Any run of characters, including ':' */
export const SPAN = -1;
/** Any run of characters except ':' */
export const STAR = -2;
/** Exactly one character (never ':' in ARN mode) */
export const ONE = -3;
/** Exactly one character, including ':' */
export const ANY_ONE = -4;

const COLON = 58;

/** Literal characters are stored as their UTF-16 code unit; wildcards are negative. */
export type Pattern = readonly number[];

export type PatternMode = 'arn' | 'text';

export function parsePattern(source: string, mode: PatternMode): Pattern {
  const tokens: number[] = [];
  for (let i = 0; i < source.length; i++) {
    const c = source.charCodeAt(i);
    if (c === 42 /* * */) {
      const next = i + 1 < source.length ? source.charCodeAt(i + 1) : COLON;
      const spans = mode === 'text' || next === COLON;
      pushStar(tokens, spans ? SPAN : STAR);
    } else if (c === 63 /* ? */) {
      pushOne(tokens, mode === 'text' ? ANY_ONE : ONE);
    } else {
      tokens.push(c);
    }
  }
  return tokens;
}

/**
 * A pattern for the real ARNs of a given shape, used to ask about resources that do not exist. Unlike in a policy, a
 * `*` for the partition, service, region or account stands for that one part and never runs on into the next.
 */
export function parseShape(source: string): Pattern {
  let colons = 0;
  return parsePattern(source, 'arn').map((t) => {
    if (t === COLON) colons++;
    return t === SPAN && colons < 5 ? STAR : t;
  });
}

export function literalPattern(source: string): Pattern {
  const tokens: number[] = new Array<number>(source.length);
  for (let i = 0; i < source.length; i++) tokens[i] = source.charCodeAt(i);
  return tokens;
}

/** Collapses adjacent stars. `**` and `*` followed by a wider star are equivalent to the wider star. */
function pushStar(tokens: number[], star: number): void {
  const last = tokens[tokens.length - 1];
  if (last === SPAN) return;
  if (last === STAR) {
    if (star === SPAN) tokens[tokens.length - 1] = SPAN;
    return;
  }
  tokens.push(star);
}

/**
 * Canonical order within a run of wildcards is "single characters first, star last"
 * (`*?` and `?*` denote the same language). Without this, `covers` would be incomplete.
 */
function pushOne(tokens: number[], one: number): void {
  const last = tokens[tokens.length - 1];
  if (last === SPAN || last === STAR) {
    tokens[tokens.length - 1] = one;
    tokens.push(last);
  } else {
    tokens.push(one);
  }
}

export function concatPatterns(parts: readonly Pattern[]): Pattern {
  const tokens: number[] = [];
  for (const part of parts) {
    for (const t of part) {
      if (t === SPAN || t === STAR) pushStar(tokens, t);
      else if (t === ONE || t === ANY_ONE) pushOne(tokens, t);
      else tokens.push(t);
    }
  }
  return tokens;
}

const isStar = (t: number | undefined): boolean => t === SPAN || t === STAR;

/** Whether the single pattern token `outer` accepts everything the token `inner` can produce. */
function accepts(outer: number, inner: number): boolean {
  if (outer === inner) return true;
  switch (outer) {
    case SPAN:
      return true;
    case ANY_ONE:
      return inner >= 0 || inner === ONE;
    case STAR:
      return inner === ONE || (inner >= 0 && inner !== COLON);
    case ONE:
      return inner >= 0 && inner !== COLON;
    default:
      return false;
  }
}

/** L(inner) ⊆ L(outer). Exact; plain matching when `inner` is literal. */
export function covers(outer: Pattern, inner: Pattern): boolean {
  return coversTokenwise(outer, inner) || (!isLiteral(inner) && !isLiteral(outer) && includes(outer, inner));
}

/**
 * Simulates `outer` as an NFA over the tokens of `inner`, letting a wildcard of `inner` be
 * consumed only by a wildcard that is at least as wide. Exact for a literal `inner`, which is
 * the hot path. For a wildcard `inner` a positive answer is right, but a negative one may not
 * be: `?*` ⊇ `*a` holds although no single token of `?*` accounts for the leading star.
 */
function coversTokenwise(outer: Pattern, inner: Pattern): boolean {
  const m = outer.length;
  if (m === 1 && outer[0] === SPAN) return true;

  // Fast rejection on the literal prefix: most policy statements fail here.
  let p = 0;
  while (p < m) {
    const t = outer[p] as number;
    if (t < 0) break;
    if (inner[p] !== t) return false;
    p++;
  }
  if (p === m) return inner.length === m;
  if (p === m - 1 && outer[p] === SPAN) return true;

  let current = new Uint8Array(m + 1);
  let next = new Uint8Array(m + 1);
  const close = (set: Uint8Array): void => {
    for (let i = p; i < m; i++) if (set[i] && isStar(outer[i])) set[i + 1] = 1;
  };
  current[p] = 1;
  close(current);
  for (let j = p; j < inner.length; j++) {
    const symbol = inner[j] as number;
    let alive = false;
    next.fill(0);
    for (let i = p; i < m; i++) {
      if (!current[i]) continue;
      const t = outer[i] as number;
      if (!accepts(t, symbol)) continue;
      next[isStar(t) ? i : i + 1] = 1;
      alive = true;
    }
    if (!alive) return false;
    close(next);
    [current, next] = [next, current];
  }
  return current[m] === 1;
}

const INCLUSION_BUDGET = 20_000;

/**
 * Exact inclusion by exploring pairs (position in `inner`, set of positions in `outer`) reachable
 * by a common prefix. It suffices to try the characters that occur in either pattern, a colon, and
 * one character that occurs in neither. Gives up conservatively ("not covered") on huge patterns.
 */
function includes(outer: Pattern, inner: Pattern): boolean {
  const FRESH = 0xffff;
  const alphabet = [...new Set([...outer, ...inner].filter((t) => t >= 0)), COLON, FRESH];
  const close = (positions: Iterable<number>): number[] => {
    const set = new Set(positions);
    for (const i of set) if (isStar(outer[i])) set.add(i + 1);
    return [...set].sort((a, b) => a - b);
  };
  const seen = new Set<string>();
  const queue: [number, number[]][] = [[0, close([0])]];
  for (let next = queue.pop(); next; next = queue.pop()) {
    const [i, set] = next;
    const key = `${i}:${set.join()}`;
    if (seen.has(key)) continue;
    if (seen.size > INCLUSION_BUDGET) return false;
    seen.add(key);
    if (i === inner.length) {
      if (!set.includes(outer.length)) return false;
      continue;
    }
    const token = inner[i] as number;
    if (isStar(token)) queue.push([i + 1, set]);
    for (const c of alphabet) {
      if (!accepts(token, c)) continue;
      const after = set.flatMap((j) => {
        const t = outer[j];
        return t !== undefined && accepts(t, c) ? [isStar(t) ? j : j + 1] : [];
      });
      queue.push([isStar(token) ? i : i + 1, close(after)]);
    }
  }
  return true;
}

export function matches(pattern: Pattern, value: string): boolean {
  return coversTokenwise(pattern, literalPattern(value));
}

/** The narrower of two single-character classes, or null when they are disjoint. */
function meet(a: number, b: number): number | null {
  if (accepts(a, b)) return isStar(b) ? null : b;
  if (accepts(b, a)) return isStar(a) ? null : a;
  if (a === STAR && b === ANY_ONE) return ONE;
  if (b === STAR && a === ANY_ONE) return ONE;
  return null;
}

/** A pattern whose language is a non-empty subset of L(a) ∩ L(b), or null when they are disjoint. */
export function intersect(a: Pattern, b: Pattern): Pattern | null {
  if (coversTokenwise(a, b)) return b;
  if (coversTokenwise(b, a)) return a;
  const width = b.length + 1;
  const dead = new Uint8Array((a.length + 1) * width);

  const walk = (i: number, j: number): number[] | null => {
    if (i === a.length && j === b.length) return [];
    const id = i * width + j;
    if (dead[id]) return null;
    dead[id] = 1; // a state is only worth exploring once: success returns immediately

    const x = a[i];
    const y = b[j];
    const xs = isStar(x);
    const ys = isStar(y);
    if (xs && ys) {
      const both = x === STAR || y === STAR ? STAR : SPAN;
      const rest = walk(i + 1, j) ?? walk(i, j + 1);
      return rest && [both, ...rest];
    }
    const close = (): number[] | null => (xs ? walk(i + 1, j) : ys ? walk(i, j + 1) : null);
    // A wildcard only runs on past a colon if it has to. The overlap of `arn:aws:iam::*:role/ci` with a role in one
    // account is that role, not one whose name happens to continue with `:role/ci`.
    const early = x === COLON || y === COLON;
    const closed = early ? close() : null;
    if (closed) return closed;
    const symbol = x === undefined || y === undefined ? null : meet(x, y);
    const rest = symbol === null ? null : walk(xs ? i : i + 1, ys ? j : j + 1);
    if (rest) return [symbol as number, ...rest];
    return early ? null : close();
  };

  const tokens = walk(0, 0);
  return tokens && concatPatterns([tokens]);
}

export const isLiteral = (pattern: Pattern): boolean => pattern.every((t) => t >= 0);

export function patternToString(pattern: Pattern): string {
  let out = '';
  for (const t of pattern) out += t >= 0 ? String.fromCharCode(t) : isStar(t) ? '*' : '?';
  return out;
}

/** Produces a concrete member of the pattern's language. `fill` replaces each `*`. */
export function sample(pattern: Pattern, fill = 'cloudgraph'): string {
  let out = '';
  for (const t of pattern) out += t >= 0 ? String.fromCharCode(t) : isStar(t) ? fill : 'x';
  return out;
}

/**
 * A member of the pattern that equals `text` when case is ignored, or null. Needed where one
 * condition compares case-insensitively and another one, on the same key, does not.
 */
export function memberIgnoringCase(pattern: Pattern, text: string): string | null {
  const width = text.length + 1;
  const dead = new Uint8Array((pattern.length + 1) * width);
  const walk = (i: number, j: number): string | null => {
    if (i === pattern.length) return j === text.length ? '' : null;
    const id = i * width + j;
    if (dead[id]) return null;
    dead[id] = 1;
    const t = pattern[i] as number;
    if (isStar(t)) {
      const skipped = walk(i + 1, j);
      if (skipped !== null) return skipped;
    }
    if (j === text.length) return null;
    const c = text[j] as string;
    const emitted = t >= 0 ? String.fromCharCode(t) : c;
    if (t >= 0 ? emitted.toLowerCase() !== c.toLowerCase() : !accepts(t, c.charCodeAt(0))) return null;
    const rest = walk(isStar(t) ? i : i + 1, j + 1);
    return rest === null ? null : emitted + rest;
  };
  return walk(0, 0);
}
