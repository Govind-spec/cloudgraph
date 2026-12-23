import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { covers, intersect, matches, parsePattern, sample, type PatternMode } from '../src/policy/pattern.ts';

const P = (s: string, mode: PatternMode = 'arn') => parsePattern(s, mode);

/** Independent oracle: the same semantics expressed as a regular expression. */
function oracle(pattern: string, value: string, mode: PatternMode): boolean {
  let source = '';
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i] as string;
    if (c === '*') source += mode === 'text' || i + 1 === pattern.length || pattern[i + 1] === ':' ? '[^]*' : '[^:]*';
    else if (c === '?') source += mode === 'text' ? '[^]' : '[^:]';
    else source += c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${source}$`).test(value);
}

const glob = fc.string({ unit: fc.constantFrom('a', 'b', ':', '*', '?'), maxLength: 7 });
const text = fc.string({ unit: fc.constantFrom('a', 'b', ':', 'z'), maxLength: 7 });
const mode = fc.constantFrom<PatternMode>('arn', 'text');

describe('wildcard matching', () => {
  it.each([
    ['arn:aws:s3:::logs/*', 'arn:aws:s3:::logs/2026/01/a.gz', true],
    ['arn:aws:s3:::logs/*', 'arn:aws:s3:::logs', false],
    ['arn:aws:iam::*:role/ci', 'arn:aws:iam::111111111111:role/ci', true],
    ['arn:aws:iam::111111111111:role/dev-*', 'arn:aws:iam::111111111111:role/prod-admin', false],
    ['arn:aws:lambda:*', 'arn:aws:lambda:us-east-1:111111111111:function:f', true],
    ['arn:aws:lambda:us-*-1:111111111111:function:f', 'arn:aws:lambda:us-east-1:111111111111:function:f', true],
    ['*', 'arn:aws:s3:::anything', true],
    ['arn:aws:s3:::data-?', 'arn:aws:s3:::data-1', true],
    ['arn:aws:s3:::data-?', 'arn:aws:s3:::data-12', false],
  ])('%s vs %s → %s', (pattern, value, expected) => {
    expect(matches(P(pattern), value)).toBe(expected);
  });

  it('confines a wildcard to its ARN segment unless it ends the segment', () => {
    expect(matches(P('arn:aws:sns:us-east-1:1:a*z'), 'arn:aws:sns:us-east-1:1:abcz')).toBe(true);
    expect(matches(P('arn:aws:sns:us-east-1:1:a*z'), 'arn:aws:sns:us-east-1:1:a:z')).toBe(false);
    expect(matches(P('arn:aws:sns:us-east-1:1:a*'), 'arn:aws:sns:us-east-1:1:a:z')).toBe(true);
  });

  it('agrees with a regular expression oracle', async () => {
    await fc.assert(fc.property(glob, text, mode, (p, s, m) => matches(P(p, m), s) === oracle(p, s, m)), { numRuns: 20_000 });
  });

  it('stays fast on patterns that make backtracking matchers explode', () => {
    // Takes about 50 ms, and grows with pattern length × text length. A backtracking matcher would not finish at all, so
    // the limit is far above what a busy machine needs.
    expect(matches(P(`${'a*'.repeat(200)}b`, 'text'), 'a'.repeat(5_000))).toBe(false);
  }, 20_000);
});

describe('language inclusion', () => {
  it.each([
    ['arn:aws:s3:::*', 'arn:aws:s3:::logs/*', true],
    ['arn:aws:s3:::logs/*', 'arn:aws:s3:::*', false],
    ['*?', '?*', true],
    ['a??*', 'a*', false],
    ['a*', 'a?b*', true],
    ['?*', '*a', true],
    ['*a*', '*ba', true],
  ])('covers(%s, %s) is %s', (outer, inner, expected) => {
    expect(covers(P(outer, 'text'), P(inner, 'text'))).toBe(expected);
  });

  it('is exact: it holds if and only if no short word separates the two patterns', async () => {
    const words: string[] = [''];
    for (let i = 0; i < words.length && words.length < 5_461; i++) {
      for (const c of ['a', ':', 'z', 'y']) words.push(words[i] + c);
    }
    const short = fc.string({ unit: fc.constantFrom('a', ':', '*', '?'), maxLength: 4 });
    await fc.assert(
      fc.property(short, short, mode, (a, b, m) => {
        const [outer, inner] = [P(a, m), P(b, m)];
        return covers(outer, inner) === words.every((w) => !matches(inner, w) || matches(outer, w));
      }),
      { numRuns: 1_500 },
    );
  });
});

describe('intersection', () => {
  it('returns null exactly when the patterns are disjoint, and a common member otherwise', async () => {
    await fc.assert(
      fc.property(glob, glob, mode, text, (a, b, m, s) => {
        const both = intersect(P(a, m), P(b, m));
        if (both === null) return !(matches(P(a, m), s) && matches(P(b, m), s));
        const member = sample(both, 'z');
        return matches(P(a, m), member) && matches(P(b, m), member);
      }),
      { numRuns: 20_000 },
    );
  });
});
